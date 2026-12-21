use crate::{firewall, policy, startup};
use anyhow::{Context, Result, bail, ensure};
use windows::{
    Win32::{
        Foundation::*,
        System::{Com::*, Threading::*},
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::{HSTRING, PCWSTR, w},
};

pub(crate) fn com<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
    }
    let _apt = Apartment;
    f()
}
pub(crate) fn protected(s: &str) -> bool {
    let s = s.to_lowercase().replace('/', r"\");
    let base = s.rsplit('\\').next().unwrap_or(&s);
    if base.contains("codex") || base.starts_with("system-good") {
        return true;
    }
    [
        r"\windows\",
        r"%windir%",
        r"%systemroot%",
        r"\codex\",
        r"\.codex\",
        "openai",
        "chatgpt",
        "system-good.exe",
        "mstsc",
        "msrdc",
        "rdp",
        "remote",
        "rustdesk",
        "todesk",
        "sunlogin",
        "anydesk",
        "teamviewer",
        "向日葵",
        "远程",
        "parsec",
        "dwagent",
        "tailscale",
        "zerotier",
        "wireguard",
        "clash",
        "mihomo",
        "proxy",
        "v2ray",
        "xray",
        "sing-box",
        "vpn",
        "msedgewebview2",
        "defender",
        "securityhealth",
        "antivirus",
        "msmpeng",
        "sense.exe",
        "huorong",
        "火绒",
        "安全中心",
        "360safe",
        "avast",
        "kaspersky",
        "crowdstrike",
        "winlogon",
        "lsass.exe",
        "svchost.exe",
        "services.exe",
        "explorer.exe",
        "powershell.exe",
        "cmd.exe",
        "rundll32.exe",
        "wscript.exe",
        "cscript.exe",
    ]
    .iter()
    .any(|p| s.contains(p))
}
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(
    tag = "kind",
    content = "target",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Action {
    Block(String),
    Unblock(String),
    DisableStart(String),
    EnableStart(String),
    DisableUpdates,
    RestoreUpdates,
    RestrictUpdateService,
    RestoreUpdateService,
    ExcludeDrivers,
    RestoreDrivers,
    EnableDailyPause,
    StopDailyPause,
    RestoreDailyPause,
    EnableLogin,
    DisableLogin,
}
impl Action {
    pub fn key(&self) -> &'static str {
        match self {
            Self::Block(_) => "block",
            Self::Unblock(_) => "unblock",
            Self::DisableStart(_) => "disable_start",
            Self::EnableStart(_) => "enable_start",
            Self::DisableUpdates => "disable_updates",
            Self::RestoreUpdates => "restore_updates",
            Self::RestrictUpdateService => "restrict_update_service",
            Self::RestoreUpdateService => "restore_update_service",
            Self::ExcludeDrivers => "exclude_drivers",
            Self::RestoreDrivers => "restore_drivers",
            Self::EnableDailyPause => "enable_daily_pause",
            Self::StopDailyPause => "stop_daily_pause",
            Self::RestoreDailyPause => "restore_daily_pause",
            Self::EnableLogin => "enable_login",
            Self::DisableLogin => "disable_login",
        }
    }
    pub fn review(&self) -> Result<(String, bool)> {
        Ok(match self {
            Self::EnableLogin | Self::DisableLogin => (
                crate::login::review(matches!(self, Self::EnableLogin))?,
                false,
            ),
            Self::EnableDailyPause | Self::StopDailyPause | Self::RestoreDailyPause => (
                crate::rolling::review(
                    matches!(self, Self::EnableDailyPause),
                    matches!(self, Self::RestoreDailyPause),
                )?,
                true,
            ),
            Self::Block(path) => (
                format!(
                    "阻止程序直接出站\n{}\n适用于所有网络，包括局域网。代理转发或其他路径可能绕过规则。",
                    firewall::target(path)?
                ),
                true,
            ),
            Self::Unblock(path) => {
                let v = firewall::inspect(true)?;
                ensure!(
                    v["rules"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|x| x["path"] == *path),
                    "未找到对应的本应用规则"
                );
                (
                    format!("移除本应用的出站阻止规则\n{path}\n其他软件或组织规则仍可能限制连接。"),
                    true,
                )
            }
            Self::DisableStart(id) | Self::EnableStart(id) => {
                startup::review(id, matches!(self, Self::EnableStart(_)))?
            }
            Self::RestrictUpdateService | Self::RestoreUpdateService => (
                crate::update_service::review(matches!(self, Self::RestoreUpdateService))?,
                true,
            ),
            Self::ExcludeDrivers | Self::RestoreDrivers => {
                let p = policy::status()?;
                let restore = matches!(self, Self::RestoreDrivers);
                ensure!(
                    p["drivers"]["state"] == if restore { "owned" } else { "available" },
                    "驱动策略冲突，请刷新后核对"
                );
                let prompt = if restore {
                    "恢复质量更新中的原有驱动策略，Windows 可能再次提供驱动。"
                } else {
                    "请求 Windows 从质量更新中排除驱动。可能错过驱动修复。家庭版可能忽略策略，手动安装和厂商软件仍可更新驱动。仅在隔离环境验证过此开关。"
                };
                (prompt.into(), true)
            }
            Self::DisableUpdates | Self::RestoreUpdates => {
                let status = policy::status()?;
                let restoring = matches!(self, Self::RestoreUpdates);
                ensure!(
                    status["state"] == if restoring { "owned" } else { "available" },
                    "策略已变化或受管理，请刷新"
                );
                let prompt = if restoring {
                    "恢复原有自动更新策略。服务限制和暂停日期不会改变，Windows 可能恢复自动下载和安装。"
                } else {
                    "写入关闭自动更新的请求，保留至手动恢复。可能推迟安全修复，家庭版可能忽略策略。无法保证停止所有检查。服务和已有暂停日期不会改变。"
                };
                (prompt.into(), true)
            }
        })
    }
    fn apply(&self) -> Result<()> {
        match self {
            Self::Block(p) => firewall::apply(p, true),
            Self::Unblock(p) => firewall::apply(p, false),
            Self::DisableStart(id) => startup::apply(id, false),
            Self::EnableStart(id) => startup::apply(id, true),
            Self::DisableUpdates => policy::apply(false),
            Self::RestoreUpdates => policy::apply(true),
            Self::RestrictUpdateService => crate::update_service::apply(false),
            Self::RestoreUpdateService => crate::update_service::apply(true),
            Self::ExcludeDrivers => policy::drivers(false),
            Self::RestoreDrivers => policy::drivers(true),
            Self::EnableDailyPause => crate::rolling::apply(true, false),
            Self::StopDailyPause => crate::rolling::apply(false, false),
            Self::RestoreDailyPause => crate::rolling::apply(false, true),
            Self::EnableLogin => crate::login::apply(true),
            Self::DisableLogin => crate::login::apply(false),
        }
    }
    pub fn execute(&self) -> Result<()> {
        let (_, machine) = self.review()?;
        if machine && !unsafe { IsUserAnAdmin() }.as_bool() {
            self.elevate()
        } else {
            self.apply()
        }
    }
    fn elevate(&self) -> Result<()> {
        let cmd = HSTRING::from(std::env::current_exe()?.as_os_str());
        let args = HSTRING::from(format!("--confirm-system {}", self.encode()?));
        unsafe {
            let mut info = SHELLEXECUTEINFOW {
                cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
                fMask: SEE_MASK_NOCLOSEPROCESS,
                lpVerb: w!("runas"),
                lpFile: PCWSTR(cmd.as_ptr()),
                lpParameters: PCWSTR(args.as_ptr()),
                nShow: SW_SHOWNORMAL.0,
                ..Default::default()
            };
            ShellExecuteExW(&mut info).context("未获得管理员授权")?;
            let h = info.hProcess;
            ensure!(!h.is_invalid(), "无法读取管理员操作结果");
            let wait = WaitForSingleObject(h, INFINITE);
            let mut code = 1;
            let result = GetExitCodeProcess(h, &mut code);
            CloseHandle(h)?;
            ensure!(
                wait == WAIT_OBJECT_0 && result.is_ok() && code == 0,
                "操作未完成或已取消，请刷新核对"
            );
        }
        Ok(())
    }
    fn encode(&self) -> Result<String> {
        Ok(serde_json::to_vec(self)?
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect())
    }
    fn decode(s: &str) -> Result<Self> {
        ensure!(
            s.len() <= 8192
                && s.len().is_multiple_of(2)
                && s.bytes().all(|b| b.is_ascii_hexdigit()),
            "操作参数无效"
        );
        let bytes = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}
pub fn confirm_admin(s: &str) -> Result<()> {
    ensure!(unsafe { IsUserAnAdmin() }.as_bool(), "需要管理员权限");
    let a = Action::decode(s)?;
    let (detail, machine) = a.review()?;
    ensure!(machine, "不允许跨用户操作");
    let msg = HSTRING::from(format!("{detail}\n\n确认仅执行此次变更？"));
    let yes = unsafe {
        MessageBoxW(
            None,
            PCWSTR(msg.as_ptr()),
            w!("System Good · 管理员确认"),
            MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING | MB_SETFOREGROUND,
        )
    };
    if yes != IDYES {
        bail!("已取消")
    }
    a.apply()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn helper_payload() {
        let act = Action::Block(r"D:\软件 A\app.exe".into());
        assert_eq!(Action::decode(&act.encode().unwrap()).unwrap(), act);
        for s in ["00", "aa0", "ab 42", "--exec", "🧩"] {
            assert!(Action::decode(s).is_err());
        }
        assert!(serde_json::from_str::<Action>(r#"{"kind":"exec","target":"cmd"}"#).is_err());
    }
}
