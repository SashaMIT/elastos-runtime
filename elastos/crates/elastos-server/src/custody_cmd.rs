//! First-class operator CLI for custody host, node, and pool readiness.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use clap::Subcommand;
use serde::Serialize;

use crate::custody_pool_setup::{self, CustodyPreflight};

const HOST_COMPONENTS: [&str; 6] = [
    "custody",
    "chain-provider",
    "custody-provider",
    "protected-content-decrypt-provider",
    "kubo",
    "ipfs-provider",
];

#[derive(Debug, Subcommand)]
pub enum CustodyCommand {
    /// Show this Home's custody readiness and pool summary.
    Status {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Configure this host for WCI-operated custody.
    #[command(subcommand)]
    Host(CustodyHostCommand),
    /// Inspect known custody nodes.
    #[command(subcommand)]
    Nodes(CustodyNodesCommand),
    /// Check and inspect the local custody pool.
    #[command(subcommand)]
    Pool(CustodyPoolCommand),
}

#[derive(Debug, Subcommand)]
pub enum CustodyHostCommand {
    /// Install custody support and configure WCI trust and storage.
    Init {
        /// Confirm that this host is operated for WCI custody duties.
        #[arg(long, required = true)]
        wci_operated: bool,
        /// Maximum bytes of other parties' custody data kept by this host.
        #[arg(long, value_name = "BYTES")]
        max_storage_bytes: u64,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum CustodyNodesCommand {
    /// List custody-capable operator peers known to this Home.
    List {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check each known node's declared custody readiness.
    Check {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum CustodyPoolCommand {
    /// Run the unified local WCI preflight.
    Check {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Probe the installed pool's member health.
    Health {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Verify the installed signed pool again.
    Verify {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Stage or activate an epoch rollover with exactly three successor nodes.
    Rollover {
        /// Stable 16-byte operation identifier as 32 hex digits.
        #[arg(long, value_name = "HEX")]
        operation_id: String,
        /// A successor node card; use `this-home` for the local custody node.
        #[arg(long = "node-card", value_name = "CARD", num_args = 3)]
        node_cards: Vec<String>,
        /// Pool term in days. WCI default pools use the evergreen default.
        #[arg(long, default_value_t = custody_pool_setup::EVERGREEN_POOL_TERM_DAYS)]
        term_days: u16,
        /// JSON array with fresh coordinator facts, signed consents and readiness.
        #[arg(long, value_name = "FILE")]
        evidence: Option<PathBuf>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct StatusOutput {
    schema: &'static str,
    data_dir: String,
    host_trust: &'static str,
    max_storage_bytes: Option<u64>,
    preflight: CustodyPreflight,
    owned_pool: Option<serde_json::Value>,
    served_pools: usize,
}

#[derive(Serialize)]
struct NodesOutput {
    schema: &'static str,
    nodes: Vec<NodeOutput>,
}

#[derive(Serialize)]
struct NodeOutput {
    did: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    label: String,
    provides: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preflight: Option<CustodyPreflight>,
}

fn host_trust_name(data_dir: &Path) -> &'static str {
    match crate::host_trust::read_host_trust(data_dir) {
        crate::host_trust::HostTrustReadV1::Everyday => "everyday",
        crate::host_trust::HostTrustReadV1::WciOperated => "wci_operated",
        crate::host_trust::HostTrustReadV1::Refused => "refused",
    }
}

async fn status_output(data_dir: &Path) -> anyhow::Result<serde_json::Value> {
    let summary = custody_pool_setup::summary(data_dir, None, None, None).await;
    serde_json::to_value(StatusOutput {
        schema: "elastos.custody.status/v1",
        data_dir: data_dir.display().to_string(),
        host_trust: host_trust_name(data_dir),
        max_storage_bytes: crate::host_trust::host_storage_max_bytes(data_dir),
        preflight: custody_pool_setup::local_preflight(data_dir),
        owned_pool: summary.pool.map(serde_json::to_value).transpose()?,
        served_pools: summary.serving.len(),
    })
    .map_err(Into::into)
}

fn nodes_output(data_dir: &Path, check: bool) -> anyhow::Result<serde_json::Value> {
    let peers = crate::operator_control::load_operator_control(data_dir)?.peers;
    let nodes = peers
        .into_iter()
        .filter(|peer| peer.provides.iter().any(|provided| provided == "custody"))
        .map(|peer| NodeOutput {
            preflight: check.then(|| custody_pool_setup::peer_preflight(&peer)),
            did: peer.did,
            label: peer.label,
            provides: peer.provides,
        })
        .collect();
    Ok(serde_json::to_value(NodesOutput {
        schema: if check {
            "elastos.custody.nodes-check/v1"
        } else {
            "elastos.custody.nodes/v1"
        },
        nodes,
    })?)
}

fn pool_check_output(data_dir: &Path) -> serde_json::Value {
    serde_json::json!({
        "schema": "elastos.custody.pool-check/v1",
        "preflight": custody_pool_setup::local_preflight(data_dir),
    })
}

async fn pool_health_output(data_dir: &Path) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "schema": "elastos.custody.pool-health/v1",
        "probe_source": "cli_direct",
        "health": custody_pool_setup::pool_health(data_dir, None).await?,
    }))
}

fn pool_verify_output(data_dir: &Path) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "schema": "elastos.custody.pool-verify/v1",
        "verification": custody_pool_setup::verify(data_dir)?,
    }))
}

const MAX_ROLLOVER_EVIDENCE_FILE_BYTES: u64 = 64 * 1024;

fn operation_id(value: &str) -> anyhow::Result<[u8; 16]> {
    let bytes = hex::decode(value).context("operation id must be 32 hex digits")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("operation id must be 32 hex digits"))
}

fn rollover_evidence(
    path: &Path,
) -> anyhow::Result<Vec<crate::custody_pool_descriptor::RolloverMemberEvidenceInputV1>> {
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspect rollover evidence at {}", path.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_file() && metadata.len() <= MAX_ROLLOVER_EVIDENCE_FILE_BYTES,
        "rollover evidence must be a regular file no larger than 64 KiB"
    );
    let bytes = std::fs::read(path)
        .with_context(|| format!("read rollover evidence at {}", path.display()))?;
    Ok(serde_json::from_slice(&bytes)?)
}

async fn pool_rollover_output(
    data_dir: &Path,
    operation_id_hex: &str,
    node_cards: Vec<String>,
    term_days: u16,
    evidence_path: Option<&Path>,
) -> anyhow::Result<serde_json::Value> {
    let operation_id = operation_id(operation_id_hex)?;
    let cards = node_cards
        .into_iter()
        .map(|text| {
            if text == "this-home" {
                custody_pool_setup::CardInput::ThisHome
            } else {
                custody_pool_setup::CardInput::Remote { text }
            }
        })
        .collect::<Vec<_>>();
    let now = crate::auth::now_ts();
    let write = crate::custody_consent::lock_custody_writes().await;
    let prepared = custody_pool_setup::prepare_rollover(
        &write,
        data_dir,
        &cards,
        term_days,
        operation_id,
        now,
    )?;
    let Some(evidence_path) = evidence_path else {
        return Ok(serde_json::json!({
            "schema": "elastos.custody.pool-rollover-staged/v1",
            "operation_id_hex": operation_id_hex,
            "prepared": prepared,
        }));
    };
    let evidence = rollover_evidence(evidence_path)?;
    for member in &evidence {
        crate::custody_pool_descriptor::record_rollover_consent(
            &write,
            data_dir,
            operation_id,
            &member.consent_base64,
            now,
        )?;
    }
    Ok(serde_json::to_value(
        crate::custody_pool_descriptor::activate_owner_rollover(
            &write,
            data_dir,
            operation_id,
            &evidence,
            now,
        )?,
    )?)
}

fn format_human_lines(value: &serde_json::Value) -> anyhow::Result<Vec<String>> {
    let mut lines = Vec::new();
    if value["schema"] == "elastos.custody.pool-rollover-staged/v1" {
        lines.push(format!(
            "Rollover staged for operation {}.",
            value["operation_id_hex"].as_str().unwrap_or("unknown")
        ));
        lines.push("Collect approval and fresh readiness from all three successor nodes, then run the command again with --evidence.".to_string());
        return Ok(lines);
    }
    if value["schema"] == "elastos.custody.pool-rollover-activated/v1" {
        lines.push(format!(
            "Rollover activated at descriptor sequence {}.",
            value["descriptor_sequence"].as_u64().unwrap_or(0)
        ));
        return Ok(lines);
    }
    if value["schema"] == "elastos.custody.status/v1" {
        lines.push(format!(
            "Data directory: {}",
            value["data_dir"].as_str().unwrap_or("unknown")
        ));
        lines.push(format!(
            "Host trust: {}",
            value["host_trust"].as_str().unwrap_or("refused")
        ));
        lines.push(format!(
            "Storage cap: {}",
            value["max_storage_bytes"]
                .as_u64()
                .map(|bytes| format!("{bytes} bytes"))
                .unwrap_or_else(|| "unset".to_string())
        ));
        lines.push(format!(
            "Owned pool: {}",
            if value["owned_pool"].is_object() {
                "configured"
            } else {
                "none"
            }
        ));
        lines.push(format!(
            "Served pools: {}",
            value["served_pools"].as_u64().unwrap_or(0)
        ));
    }
    if let Some(nodes) = value.get("nodes").and_then(serde_json::Value::as_array) {
        if nodes.is_empty() {
            lines.push("No custody nodes are known.".to_string());
            return Ok(lines);
        }
        for node in nodes {
            let label = node["label"].as_str().filter(|label| !label.is_empty());
            lines.push(format!(
                "{}{}",
                label.map(|label| format!("{label}: ")).unwrap_or_default(),
                node["did"].as_str().unwrap_or("unknown")
            ));
            if let Some(preflight) = node.get("preflight") {
                lines.push(format!(
                    "  Readiness: {}",
                    if preflight["ready"].as_bool().unwrap_or(false) {
                        "ready"
                    } else {
                        "needs attention"
                    }
                ));
                for check in preflight["checks"].as_array().into_iter().flatten() {
                    if !check["passed"].as_bool().unwrap_or(false) {
                        lines.push(format!(
                            "  {}: fail; fix: {}",
                            check["id"].as_str().unwrap_or("check"),
                            check["fix"].as_str().unwrap_or("inspect this node")
                        ));
                    }
                }
            }
        }
        return Ok(lines);
    }
    if let Some(preflight) = value.get("preflight") {
        lines.push(format!(
            "Custody readiness: {}",
            if preflight["ready"].as_bool().unwrap_or(false) {
                "ready"
            } else {
                "needs attention"
            }
        ));
        for check in preflight["checks"].as_array().into_iter().flatten() {
            lines.push(format!(
                "{}: {}",
                check["id"].as_str().unwrap_or("check"),
                if check["passed"].as_bool().unwrap_or(false) {
                    "pass"
                } else {
                    "fail"
                }
            ));
            if let Some(fix) = check["fix"].as_str() {
                lines.push(format!("  Fix: {fix}"));
            }
        }
        if value["restart_required"].as_bool() == Some(true) {
            lines.push(
                "Restart required: restart this Home so the running process loads the updated host trust and storage cap.".to_string(),
            );
        }
        return Ok(lines);
    }
    if value["schema"] == "elastos.custody.pool-health/v1" {
        let health = &value["health"];
        if health.is_null() {
            return Ok(vec!["This Home has no installed pool.".into()]);
        }
        lines.push(format!(
            "Pool health: {}. {} of {} shares online ({} required).",
            health["status"]
                .as_str()
                .unwrap_or("unknown")
                .replace('_', " "),
            health["online"],
            health["total"],
            health["required"]
        ));
        for member in health["members"].as_array().into_iter().flatten() {
            let state = member["state"]
                .as_str()
                .unwrap_or("unknown")
                .replace('_', " ");
            let detail = member["detail"]
                .as_str()
                .map(|s| format!(" ({})", s.replace('_', " ")))
                .unwrap_or_default();
            lines.push(format!("Share {}: {state}{detail}", member["share"]));
        }
        return Ok(lines);
    }
    if value["schema"] == "elastos.custody.pool-verify/v1" {
        let verification = &value["verification"];
        return Ok(vec![format!(
            "Pool signature verified. Fingerprint: {}",
            verification["fingerprint_full"]
                .as_str()
                .context("missing verified pool fingerprint")?
        )]);
    }
    lines.push(serde_json::to_string_pretty(value)?);
    Ok(lines)
}

fn print_output(value: &serde_json::Value, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
        return Ok(());
    }
    for line in format_human_lines(value)? {
        println!("{line}");
    }
    Ok(())
}

fn host_init_setup_args(data_dir: &Path) -> Vec<OsString> {
    vec![
        OsString::from("--data-dir"),
        data_dir.as_os_str().to_os_string(),
        OsString::from("setup"),
        OsString::from("--with"),
        OsString::from(HOST_COMPONENTS.join(",")),
    ]
}

async fn install_host_components(data_dir: &Path, quiet: bool) -> anyhow::Result<()> {
    let executable = std::env::current_exe().context("find the elastos executable")?;
    let mut command = tokio::process::Command::new(executable);
    command
        .args(host_init_setup_args(data_dir))
        .env("ELASTOS_DATA_DIR", data_dir);
    if quiet {
        let output = command
            .output()
            .await
            .context("run ElastOS setup for custody host components")?;
        if !output.status.success() {
            anyhow::bail!(
                "custody host component setup failed with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    } else {
        let status = command
            .status()
            .await
            .context("run ElastOS setup for custody host components")?;
        if !status.success() {
            anyhow::bail!("custody host component setup failed with {status}");
        }
    }
    Ok(())
}

fn host_init_payload(data_dir: &Path, max_storage_bytes: u64) -> serde_json::Value {
    serde_json::json!({
        "schema": "elastos.custody.host-init/v1",
        "configured": true,
        "restart_required": true,
        "data_dir": data_dir,
        "max_storage_bytes": max_storage_bytes,
        "components": HOST_COMPONENTS,
        "preflight": custody_pool_setup::local_preflight(data_dir),
    })
}

async fn host_init(
    data_dir: &Path,
    wci_operated: bool,
    max_storage_bytes: u64,
    json: bool,
) -> anyhow::Result<serde_json::Value> {
    if !wci_operated {
        anyhow::bail!("custody host init requires --wci-operated");
    }
    if max_storage_bytes == 0 {
        anyhow::bail!("a WCI-operated host needs a storage maximum above zero: pass --max-storage-bytes <bytes>");
    }
    install_host_components(data_dir, json).await?;
    crate::setup::choose_host_trust_mode(
        data_dir,
        crate::host_trust::HostTrustModeV1::WciOperated,
        Some(max_storage_bytes),
    )?;
    Ok(host_init_payload(data_dir, max_storage_bytes))
}

pub async fn run(command: CustodyCommand, data_dir: &Path) -> anyhow::Result<()> {
    match command {
        CustodyCommand::Status { json } => print_output(&status_output(data_dir).await?, json),
        CustodyCommand::Host(CustodyHostCommand::Init {
            wci_operated,
            max_storage_bytes,
            json,
        }) => print_output(
            &host_init(data_dir, wci_operated, max_storage_bytes, json).await?,
            json,
        ),
        CustodyCommand::Nodes(CustodyNodesCommand::List { json }) => {
            print_output(&nodes_output(data_dir, false)?, json)
        }
        CustodyCommand::Nodes(CustodyNodesCommand::Check { json }) => {
            print_output(&nodes_output(data_dir, true)?, json)
        }
        CustodyCommand::Pool(CustodyPoolCommand::Check { json }) => {
            print_output(&pool_check_output(data_dir), json)
        }
        CustodyCommand::Pool(CustodyPoolCommand::Health { json }) => {
            print_output(&pool_health_output(data_dir).await?, json)
        }
        CustodyCommand::Pool(CustodyPoolCommand::Verify { json }) => {
            print_output(&pool_verify_output(data_dir)?, json)
        }
        CustodyCommand::Pool(CustodyPoolCommand::Rollover {
            operation_id,
            node_cards,
            term_days,
            evidence,
            json,
        }) => print_output(
            &pool_rollover_output(
                data_dir,
                &operation_id,
                node_cards,
                term_days,
                evidence.as_deref(),
            )
            .await?,
            json,
        ),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: CustodyCommand,
    }

    #[test]
    fn parses_every_custody_leaf_and_json_flag() {
        for args in [
            vec!["custody", "status", "--json"],
            vec![
                "custody",
                "host",
                "init",
                "--wci-operated",
                "--max-storage-bytes",
                "4096",
                "--json",
            ],
            vec!["custody", "nodes", "list", "--json"],
            vec!["custody", "nodes", "check", "--json"],
            vec!["custody", "pool", "check", "--json"],
            vec!["custody", "pool", "health", "--json"],
            vec!["custody", "pool", "verify", "--json"],
            vec![
                "custody",
                "pool",
                "rollover",
                "--operation-id",
                "01010101010101010101010101010101",
                "--node-card",
                "card-a",
                "card-b",
                "card-d",
                "--json",
            ],
        ] {
            TestCli::try_parse_from(args).unwrap();
        }
        assert!(TestCli::try_parse_from([
            "custody",
            "host",
            "init",
            "--max-storage-bytes",
            "4096"
        ])
        .is_err());
    }

    #[tokio::test]
    async fn read_only_commands_have_stable_json_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("elastos");
        std::fs::create_dir(&data_dir).unwrap();

        let status = status_output(&data_dir).await.unwrap();
        assert_eq!(status["schema"], "elastos.custody.status/v1");
        assert!(status["preflight"]["checks"].is_array());
        assert!(status.get("owned_pool").is_some());
        assert!(status["served_pools"].is_number());

        assert!(format_human_lines(&status)
            .unwrap()
            .contains(&format!("Data directory: {}", data_dir.display())));
        let list = nodes_output(&data_dir, false).unwrap();
        assert_eq!(list["schema"], "elastos.custody.nodes/v1");
        assert!(list["nodes"].is_array());
        let check = nodes_output(&data_dir, true).unwrap();
        assert_eq!(check["schema"], "elastos.custody.nodes-check/v1");

        let pool = pool_check_output(&data_dir);
        assert_eq!(pool["schema"], "elastos.custody.pool-check/v1");
        assert!(pool["preflight"]["ready"].is_boolean());

        let health = pool_health_output(&data_dir).await.unwrap();
        assert_eq!(health["schema"], "elastos.custody.pool-health/v1");
        assert_eq!(health["probe_source"], "cli_direct");
        assert_eq!(health["health"], serde_json::Value::Null);
        assert_eq!(
            format_human_lines(&health).unwrap(),
            ["This Home has no installed pool."]
        );

        let error = pool_verify_output(&data_dir).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<custody_pool_setup::CustodyRefusal>()
                .unwrap()
                .code(),
            "no_pool"
        );
    }

    #[test]
    fn human_health_and_verify_identify_pool_and_shares() {
        let health = serde_json::json!({"schema":"elastos.custody.pool-health/v1", "health":{
            "status":"at_risk", "online":2, "total":3, "required":2, "members":[
                {"share":3, "state":"not_answering", "detail":"not_running"}]}});
        assert_eq!(
            format_human_lines(&health).unwrap(),
            [
                "Pool health: at risk. 2 of 3 shares online (2 required).",
                "Share 3: not answering (not running)"
            ]
        );
        let verified = serde_json::json!({"schema":"elastos.custody.pool-verify/v1","verification":{"verified":true,"fingerprint_full":"sha256:abcd"}});
        assert_eq!(
            format_human_lines(&verified).unwrap(),
            ["Pool signature verified. Fingerprint: sha256:abcd"]
        );
    }

    #[test]
    fn host_init_setup_args_preserves_custom_non_elastos_data_dir() {
        let custom = Path::new("/tmp/sandbox-custom-home/node-a");
        let args = host_init_setup_args(custom);
        assert_eq!(
            args,
            vec![
                OsString::from("--data-dir"),
                OsString::from("/tmp/sandbox-custom-home/node-a"),
                OsString::from("setup"),
                OsString::from("--with"),
                OsString::from(HOST_COMPONENTS.join(",")),
            ]
        );
    }

    #[tokio::test]
    async fn host_init_refuses_zero_storage_before_invoking_setup() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("sandbox-a");
        std::fs::create_dir(&data_dir).unwrap();
        let err = host_init(&data_dir, true, 0, true).await.unwrap_err();
        assert!(err.to_string().contains("storage maximum"), "{err}");
    }

    #[test]
    fn host_init_human_output_surfaces_restart_required() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("custom-node");
        let value = host_init_payload(&data_dir, 4096);
        assert_eq!(value["schema"], "elastos.custody.host-init/v1");
        assert_eq!(value["restart_required"], true);
        let components = value["components"].as_array().unwrap();
        for name in ["custody", "chain-provider"] {
            assert!(
                components.contains(&serde_json::json!(name)),
                "{components:?}"
            );
        }
        assert_eq!(value["max_storage_bytes"], 4096);
        let lines = format_human_lines(&value).unwrap();
        assert!(
            lines.iter().any(|line| line.contains("Restart required")),
            "{lines:?}"
        );
    }

    #[test]
    fn nodes_output_excludes_peers_without_custody_role() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("node");
        let empty_peer_dir = dir.path().join("peer-a");
        let custody_peer_dir = dir.path().join("peer-b");
        std::fs::create_dir(&data_dir).unwrap();
        std::fs::create_dir(&empty_peer_dir).unwrap();
        std::fs::create_dir(&custody_peer_dir).unwrap();
        let empty_did = elastos_identity::load_or_create_did(&empty_peer_dir)
            .unwrap()
            .1;
        let custody_did = elastos_identity::load_or_create_did(&custody_peer_dir)
            .unwrap()
            .1;
        crate::operator_control::upsert_peer(
            &data_dir,
            crate::operator_control::OperatorPeer {
                did: empty_did,
                provides: vec![],
                ..crate::operator_control::OperatorPeer::default()
            },
        )
        .unwrap();
        crate::operator_control::upsert_peer(
            &data_dir,
            crate::operator_control::OperatorPeer {
                did: custody_did.clone(),
                provides: vec![
                    "chain".to_string(),
                    "custody".to_string(),
                    "ipfs".to_string(),
                ],
                ..crate::operator_control::OperatorPeer::default()
            },
        )
        .unwrap();

        let list = nodes_output(&data_dir, false).unwrap();
        let dids: Vec<_> = list["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["did"].as_str().unwrap())
            .collect();
        assert_eq!(dids, vec![custody_did.as_str()]);
    }
}
