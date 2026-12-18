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
    let managed = reg(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
    )
    .is_some();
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
    Ok(
        json!({"feature":f,"quality":q,"expiration":u,"state":state,"policy_key_present":managed,"source":"registry_diagnostic","renewal":"user_action_required","review_date":next.map(|x|x.to_string()),"suggested_date":suggestion.map(|x|x.to_string())}),
    )
}
pub fn startup() -> Result<Value> {
    let mut out = Vec::new();
    for (h, scope) in [
        (HKEY_CURRENT_USER, "当前用户"),
        (HKEY_LOCAL_MACHINE, "本机"),
    ] {
        for (key, label) in [
            (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run"),
            (
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                "Run 32",
            ),
            (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "RunOnce",
            ),
        ] {
            if let Some(k) = reg(h, key) {
                for (name, _) in k.enum_values().flatten().take(500) {
                    out.push(json!({"name":name,"scope":scope,"kind":label}));
                }
            }
        }
    }
    for (var, scope) in [("APPDATA", "当前用户"), ("ProgramData", "本机")] {
        if let Some(p) = std::env::var_os(var) {
            let path = PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if let Ok(entries) = std::fs::read_dir(path) {
                for f in entries.flatten().take(500) {
                    let name = f.file_name().to_string_lossy().to_string();
                    if !name.eq_ignore_ascii_case("desktop.ini") {
                        out.push(json!({"name":name,"scope":scope,"kind":"启动目录"}))
                    }
                }
            }
        }
    }
    let mut unreadable = true;
    if let Some(s) = reg(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") {
        unreadable = false;
        for name in s.enum_keys().flatten() {
            if let Ok(k) = s.open_subkey(&name)
                && k.get_value::<u32, _>("Start").ok() == Some(2)
                && k.get_value::<u32, _>("Type").unwrap_or_default() & 0x30 != 0
            {
                out.push(json!({"name":name,"scope":"本机","kind":"自动服务"}))
            }
        }
    }
    Ok(json!({"rows":out,"services_unreadable":unreadable,"scope":"registration_only"}))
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
fn sys() -> Result<PathBuf> {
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
