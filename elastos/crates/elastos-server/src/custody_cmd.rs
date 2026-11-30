//! First-class operator CLI for custody host, node, and pool readiness.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use clap::Subcommand;
use serde::Serialize;

use crate::custody_pool_setup::{self, CustodyPreflight};

const HOST_COMPONENTS: [&str; 4] = [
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
        .filter(|peer| {
            peer.provides.is_empty() || peer.provides.iter().any(|provided| provided == "custody")
        })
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
        "health": custody_pool_setup::pool_health(data_dir, None).await?,
    }))
}

fn pool_verify_output(data_dir: &Path) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "schema": "elastos.custody.pool-verify/v1",
        "verification": custody_pool_setup::verify(data_dir)?,
    }))
}

fn print_output(value: &serde_json::Value, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(value)?);
        return Ok(());
    }
    if value["schema"] == "elastos.custody.status/v1" {
        println!(
            "Host trust: {}",
            value["host_trust"].as_str().unwrap_or("refused")
        );
        println!(
            "Storage cap: {}",
            value["max_storage_bytes"]
                .as_u64()
                .map(|bytes| format!("{bytes} bytes"))
                .unwrap_or_else(|| "unset".to_string())
        );
        println!(
            "Owned pool: {}",
            if value["owned_pool"].is_object() {
                "configured"
            } else {
                "none"
            }
        );
        println!(
            "Served pools: {}",
            value["served_pools"].as_u64().unwrap_or(0)
        );
    }
    if let Some(nodes) = value.get("nodes").and_then(serde_json::Value::as_array) {
        if nodes.is_empty() {
            println!("No custody nodes are known.");
            return Ok(());
        }
        for node in nodes {
            let label = node["label"].as_str().filter(|label| !label.is_empty());
            println!(
                "{}{}",
                label.map(|label| format!("{label}: ")).unwrap_or_default(),
                node["did"].as_str().unwrap_or("unknown")
            );
            if let Some(preflight) = node.get("preflight") {
                println!(
                    "  Readiness: {}",
                    if preflight["ready"].as_bool().unwrap_or(false) {
                        "ready"
                    } else {
                        "needs attention"
                    }
                );
                for check in preflight["checks"].as_array().into_iter().flatten() {
                    if !check["passed"].as_bool().unwrap_or(false) {
                        println!(
                            "  {}: fail; fix: {}",
                            check["id"].as_str().unwrap_or("check"),
                            check["fix"].as_str().unwrap_or("inspect this node")
                        );
                    }
                }
            }
        }
        return Ok(());
    }
    if let Some(preflight) = value.get("preflight") {
        println!(
            "Custody readiness: {}",
            if preflight["ready"].as_bool().unwrap_or(false) {
                "ready"
            } else {
                "needs attention"
            }
        );
        for check in preflight["checks"].as_array().into_iter().flatten() {
            println!(
                "{}: {}",
                check["id"].as_str().unwrap_or("check"),
                if check["passed"].as_bool().unwrap_or(false) {
                    "pass"
                } else {
                    "fail"
                }
            );
            if let Some(fix) = check["fix"].as_str() {
                println!("  Fix: {fix}");
            }
        }
        return Ok(());
    }
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn setup_data_home(data_dir: &Path) -> anyhow::Result<PathBuf> {
    let name = data_dir.file_name().and_then(|name| name.to_str());
    if name != Some("elastos") {
        anyhow::bail!(
            "custody host init needs a data directory named 'elastos'; got {}",
            data_dir.display()
        );
    }
    data_dir
        .parent()
        .map(Path::to_path_buf)
        .context("custody data directory has no parent")
}

async fn install_host_components(data_dir: &Path, quiet: bool) -> anyhow::Result<()> {
    let executable = std::env::current_exe().context("find the elastos executable")?;
    let mut command = tokio::process::Command::new(executable);
    command
        .arg("setup")
        .arg("--with")
        .arg(HOST_COMPONENTS.join(","))
        .env("XDG_DATA_HOME", setup_data_home(data_dir)?)
        .env_remove("ELASTOS_DATA_DIR");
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

async fn host_init(
    data_dir: &Path,
    wci_operated: bool,
    max_storage_bytes: u64,
    json: bool,
) -> anyhow::Result<serde_json::Value> {
    if !wci_operated {
        anyhow::bail!("custody host init requires --wci-operated");
    }
    install_host_components(data_dir, json).await?;
    crate::setup::choose_host_trust_mode(
        data_dir,
        crate::host_trust::HostTrustModeV1::WciOperated,
        Some(max_storage_bytes),
    )?;
    Ok(serde_json::json!({
        "schema": "elastos.custody.host-init/v1",
        "configured": true,
        "restart_required": true,
        "data_dir": data_dir,
        "max_storage_bytes": max_storage_bytes,
        "components": HOST_COMPONENTS,
        "preflight": custody_pool_setup::local_preflight(data_dir),
    }))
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
        assert!(health.get("health").is_some());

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
    fn host_init_json_shape_names_every_component() {
        let value = serde_json::json!({
            "schema": "elastos.custody.host-init/v1",
            "configured": true,
            "restart_required": true,
            "max_storage_bytes": 4096,
            "components": HOST_COMPONENTS,
        });
        assert_eq!(value["schema"], "elastos.custody.host-init/v1");
        assert_eq!(value["components"].as_array().unwrap().len(), 4);
        assert_eq!(value["max_storage_bytes"], 4096);
    }
}
