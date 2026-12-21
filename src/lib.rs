pub mod capture;
pub mod controls;
pub mod db;
pub mod firewall;
mod identity;
pub mod login;
pub mod mcp;
mod pause_task;
pub mod policy;
pub mod proposals;
pub mod rolling;
pub mod startup;
pub mod system;
pub mod update_check;
pub mod update_pause;
mod update_service;
pub fn lock_ui(dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .open(dir.join("ui.lock"))
}
pub fn ui_present(dir: &std::path::Path) -> bool {
    lock_ui(dir).is_err_and(|e| e.raw_os_error() == Some(32))
}
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::path::PathBuf;

pub fn directory() -> Result<PathBuf> {
    let base = std::env::current_exe()?.parent().unwrap().join("data");
    std::fs::create_dir_all(&base)?;
    Ok(base)
}
pub fn token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("系统随机数不可用"))?;
    Ok(bytes.iter().map(|x| format!("{x:02x}")).collect())
}
pub fn hash(s: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(s))
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize, rmcp::schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub key: String,
    pub value: i64,
}
impl Change {
    pub fn validate(&self) -> Result<()> {
        let ok = match self.key.as_str() {
            "agent_limit" => (1..=180).contains(&self.value),
            "retention" => (1..=730).contains(&self.value),
            "interval" => [10, 30, 60, 120].contains(&self.value),
            "enabled" | "pause_goal" | "background" => [0, 1].contains(&self.value),
            _ => false,
        };
        ensure!(ok, "不支持该配置或数值");
        Ok(())
    }
}
pub fn review(key: &str) -> Result<Value> {
    match key {
        "updates" => system::updates(),
        "startup" => system::startup(),
        "security" => system::security(),
        "promotions" => system::promotions(),
        _ => anyhow::bail!("未知检查项"),
    }
}
pub fn capabilities() -> Value {
    json!({"version":env!("CARGO_PKG_VERSION"),"mode":"silent","new_apps":"observe",
      "changes":{"agent_limit":"1..180 days, tighten only","retention":"1..730 days","enabled":"0/1","interval":[10,30,60,120],"pause_goal":"0/1 advisory only","background":"0/1"},
      "requires_local_confirmation":true,"windows_pause":"opt-in daily extension of an existing pause, unverified until policy timestamps agree","system_writes":"local confirmation only","agent_can_apply":false,
      "update_verification":"On demand, up to seven UTC calendar days within grant. No search. Absence of evidence is inconclusive.",
      "history":"UTC buckets. Samples are established TCP observations, not connections or bytes. ETW bytes are estimates when available. Local traffic can include proxies."})
}
