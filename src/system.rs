use anyhow::{Result, bail, ensure};
use chrono::{DateTime, Local};
use serde_json::{Value, json};
use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
};
use winreg::{HKEY, RegKey, enums::*};

fn reg(root: HKEY, key: &str) -> Option<RegKey> {
    RegKey::predef(root)
        .open_subkey_with_flags(key, KEY_READ)
        .ok()
}
fn number(root: HKEY, key: &str, name: &str) -> Option<u32> {
    reg(root, key)?.get_value(name).ok()
}
fn string(root: HKEY, key: &str, name: &str) -> Option<String> {
    reg(root, key)?.get_value(name).ok()
}
pub fn updates() -> Result<Value> {
    let mut data = pause_calendar()?;
    let svc = crate::update_service::status(data["policy"]["managed"] == true)
        .unwrap_or_else(|_| json!({"state":"unavailable"}));
    // Don't activate WUA just to show this page when the service is idle.
    if svc["stopped"] == false && svc["start"] != 4 {
        data["agent_report"] = json!(crate::policy::agent_report().ok());
    }
    data["service"] = svc;
    Ok(data)
}
pub fn pause_calendar() -> Result<Value> {
    pause_details(true)
}
pub fn pause_summary() -> Result<Value> {
    pause_details(false)
}
fn pause_details(inspect_task: bool) -> Result<Value> {
    let ux = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
    let status = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings";
    let date = |k| {
        string(HKEY_LOCAL_MACHINE, ux, k)
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|t| t.timestamp())
    };
    let f = date("PauseFeatureUpdatesEndTime");
    let q = date("PauseQualityUpdatesEndTime");
    let u = date("PauseUpdatesExpiryTime");
    let fs = number(HKEY_LOCAL_MACHINE, status, "PausedFeatureStatus");
    let qs = number(HKEY_LOCAL_MACHINE, status, "PausedQualityStatus");
    let policy = crate::policy::status()?;
    let managed = policy["managed"] == true;
    let now = crate::db::now();
    let consistent = f.is_some() && f == q && f == u;
    let state = if fs == Some(0) && qs == Some(0) {
        "resumed"
    } else if !consistent || fs != Some(1) || qs != Some(1) {
        "unknown"
    } else if f.unwrap_or_default() <= now {
        "expired"
    } else {
        "paused"
    };
    let mut next = None;
    let mut suggestion = None;
    if state == "paused" && !managed {
        let end = DateTime::from_timestamp(f.unwrap(), 0)
            .unwrap()
            .with_timezone(&Local)
            .date_naive();
        let today = Local::now().date_naive();
        let days = (end - today).num_days() as i32;
        use crate::update_pause::*;
        match decide(
            0,
            Permission::UserActionOnly,
            Observation::Paused {
                feature_end: days,
                quality_end: days,
                expired: false,
            },
            days,
            false,
        ) {
            Decision::CheckOn(d) => next = today.checked_add_days(chrono::Days::new(d as u64)),
            Decision::OpenSettings { suggested_end } => {
                suggestion = today.checked_add_days(chrono::Days::new(suggested_end as u64))
            }
            _ => {}
        }
    }
    let mut result = json!({"feature":f,"quality":q,"expiration":u,"state":state,"policy":policy,"policy_key_present":managed,"source":"registry_diagnostic","review_date":next.map(|x|x.to_string()),"suggested_date":suggestion.map(|x|x.to_string())});
    crate::rolling::annotate(&mut result, inspect_task);
    Ok(result)
}
pub fn startup() -> Result<Value> {
    crate::startup::list()
}
pub fn promotions() -> Result<Value> {
    let opts = [
        (
            r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            "Enabled",
            "广告标识符",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "Start_IrisRecommendations",
            "开始菜单推荐",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
            "SubscribedContent-338389Enabled",
            "使用 Windows 时获取提示",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement",
            "ScoobeSystemSettingEnabled",
            "完成设备设置建议",
        ),
        (
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            "ShowSyncProviderNotifications",
            "资源管理器同步提供商通知",
        ),
    ];
    Ok(json!(
        opts.into_iter()
            .map(|(k, v, label)| json!({"name":label,"configured":number(HKEY_CURRENT_USER,k,v)}))
            .collect::<Vec<_>>()
    ))
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32;
}
pub(crate) fn sys() -> Result<PathBuf> {
    let mut b = [0u16; 1024];
    let n = unsafe { GetSystemDirectoryW(b.as_mut_ptr(), b.len() as u32) } as usize;
    ensure!(n > 0 && n < b.len(), "Windows 目录不可用");
    Ok(String::from_utf16(&b[..n])?.into())
}
const HIDDEN: u32 = 0x08000000;
pub fn security() -> Result<Value> {
    let code = r#"$ErrorActionPreference='Stop'
 $d=$null; $f=$null
 try {$d=Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,IsTamperProtected} catch {}
 try {$f=@(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,@{n='Enabled';e={[string]$_.Enabled}})} catch {}
 [ordered]@{defender=$d;firewall=$f}|ConvertTo-Json -Depth 4 -Compress"#;
    let output = Command::new(sys()?.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .creation_flags(HIDDEN)
        .args(["-NoProfile", "-NonInteractive", "-Command", code])
        .stdin(Stdio::null())
        .output()?;
    ensure!(output.status.success(), "安全状态查询不可用");
    Ok(serde_json::from_slice(&output.stdout)?)
}
pub fn open_panel(panel: &str) -> Result<()> {
    let uri = match panel {
        "updates" => "ms-settings:windowsupdate",
        "startup" => "ms-settings:startupapps",
        "security" => "windowsdefender:",
        "ads" => "ms-settings:privacy-general",
        "start" => "ms-settings:personalization-start",
        "notifications" => "ms-settings:notifications",
        "network" => "ms-settings:network-datausage",
        "services" => {
            Command::new(sys()?.join("mmc.exe"))
                .arg(sys()?.join("services.msc"))
                .spawn()?;
            return Ok(());
        }
        "firewall" => {
            Command::new(sys()?.join("mmc.exe"))
                .arg(sys()?.join("wf.msc"))
                .spawn()?;
            return Ok(());
        }
        _ => bail!("未知系统入口"),
    };
    Command::new(sys()?.parent().unwrap().join("explorer.exe"))
        .arg(uri)
        .spawn()?;
    Ok(())
}
