use crate::controls::{com, protected};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use windows::{
    Win32::{
        Foundation::VARIANT_TRUE,
        NetworkManagement::WindowsFirewall::*,
        System::{Com::*, Ole::IEnumVARIANT, Variant::VARIANT},
    },
    core::{BSTR, Interface},
};

const DESCRIPTION: &str = "System Good outbound application rule";
const PREFIX: &str = "SystemGood-Out-";
fn name(path: &str) -> String {
    format!("{PREFIX}{}", crate::hash(&path.to_lowercase()))
}

fn syntax(s: &str) -> Result<()> {
    let bytes = s.as_bytes();
    ensure!(
        (7..=512).contains(&bytes.len())
            && bytes[0].is_ascii_alphabetic()
            && &bytes[1..3] == b":\\"
            && s.to_ascii_lowercase().ends_with(".exe")
            && !s[3..].contains(['*', '?', '%', '"', ':', '|', '/', '<', '>'])
            && !s
                .chars()
                .any(|c| c.is_control()
                    || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
            && s[3..]
                .split('\\')
                .all(|x| !x.is_empty() && !x.ends_with(['.', ' '])),
        "只支持本地磁盘上 EXE 的完整路径"
    );
    Ok(())
}
pub fn target(path: &str) -> Result<String> {
    syntax(path)?;
    ensure!(!protected(path), "系统、远控、代理、安全或管理程序受保护");
    let drive: Vec<_> = path[..3].encode_utf16().chain([0]).collect();
    ensure!(
        unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(drive.as_ptr()) } == 3,
        "请使用本机固定磁盘"
    );
    let p = std::fs::canonicalize(path).context("找不到程序，请刷新或选择新路径")?;
    ensure!(p.is_file(), "目标不是程序");
    let full = p.to_str().context("路径编码错误")?;
    let resolved = full.strip_prefix(r"\\?\").unwrap_or(full);
    syntax(resolved)?;
    ensure!(
        resolved.to_lowercase() == path.to_lowercase() && !protected(resolved),
        "不允许路径别名或受保护的程序"
    );
    Ok(resolved.into())
}

fn processes() -> Result<Vec<String>> {
    use windows_sys::Win32::{Foundation::*, System::Diagnostics::ToolHelp::*};
    let mut items = std::collections::BTreeMap::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        ensure!(h != INVALID_HANDLE_VALUE, "进程列表不可用");
        let mut info = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut more = Process32FirstW(h, &mut info);
        while more != 0 {
            let path = crate::capture::process(info.th32ProcessID);
            if syntax(&path).is_ok() && !protected(&path) {
                items.insert(path.to_lowercase(), path);
            }
            more = Process32NextW(h, &mut info);
        }
        CloseHandle(h);
    }
    let mut paths: Vec<_> = items.into_values().collect();
    paths.sort_by_cached_key(|s| s.rsplit('\\').next().unwrap_or_default().to_lowercase());
    Ok(paths)
}

fn ready(p: &INetFwPolicy2) -> Result<bool> {
    unsafe {
        let active = p.CurrentProfileTypes()?;
        if active & 7 == 0 || p.LocalPolicyModifyState()? == NET_FW_MODIFY_STATE_GP_OVERRIDE {
            return Ok(false);
        }
        for bit in [1, 2, 4] {
            if active & bit != 0 && !p.get_FirewallEnabled(NET_FW_PROFILE_TYPE2(bit))?.as_bool() {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
fn lookup(rules: &INetFwRules, id: &BSTR) -> Result<Option<INetFwRule>> {
    match unsafe { rules.Item(id) } {
        Ok(r) => Ok(Some(r)),
        Err(e) if e.code().0 as u32 == 0x80070002 => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn owned(r: &INetFwRule, path: &str) -> Result<bool> {
    unsafe {
        Ok(r.Description()? == DESCRIPTION
            && r.Name()? == name(path)
            && r.ApplicationName()?.to_string().to_lowercase() == path.to_lowercase()
            && r.Direction()? == NET_FW_RULE_DIR_OUT
            && r.Action()? == NET_FW_ACTION_BLOCK)
    }
}
fn complete(r: &INetFwRule) -> Result<bool> {
    unsafe {
        Ok(r.Enabled()?.as_bool()
            && r.Profiles()? & 7 == 7
            && r.Protocol()? == NET_FW_IP_PROTOCOL_ANY.0
            && r.RemoteAddresses()? == "*"
            && r.LocalAddresses()? == "*")
    }
}
pub fn inspect(local: bool) -> Result<Value> {
    com(|| unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL)?;
        let rules = policy.Rules()?;
        let en: IEnumVARIANT = rules._NewEnum()?.cast()?;
        let mut rows = Vec::new();
        loop {
            let mut var = [VARIANT::default()];
            let mut count = 0;
            en.Next(&mut var, &mut count).ok()?;
            if count == 0 {
                break;
            }
            let rule: INetFwRule = IDispatch::try_from(&var[0])?.cast()?;
            let n = rule.Name()?.to_string();
            let Some(id) = n.strip_prefix(PREFIX) else {
                continue;
            };
            let path = rule.ApplicationName()?.to_string();
            if !owned(&rule, &path)? {
                continue;
            }
            let mut row = json!({"id":id,"configured":complete(&rule)?});
            if local {
                row["path"] = json!(path);
                row["exists"] = json!(std::path::Path::new(&path).is_file());
            }
            rows.push(row)
        }
        let mut v = json!({"rules":rows,"ready":ready(&policy)?});
        if local {
            v["processes"] = json!(processes()?);
        }
        Ok(v)
    })
}
pub(crate) fn apply(path: &str, block: bool) -> Result<()> {
    syntax(path)?;
    if block {
        target(path)?;
    }
    com(|| unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL)?;
        let rules = policy.Rules()?;
        let id = BSTR::from(name(path));
        let old = lookup(&rules, &id).context("检查已有规则")?;
        if !block {
            let r = old.context("该规则已经不存在")?;
            ensure!(owned(&r, path)?, "目标或规则已变化，拒绝删除");
            rules.Remove(&id)?;
            ensure!(
                lookup(&rules, &id)?.is_none(),
                "撤销未通过回读，请检查防火墙"
            );
            return Ok(());
        }
        ensure!(old.is_none(), "已存在同名规则，请先复核");
        ensure!(
            ready(&policy).context("查询活动策略")?,
            "活动防火墙未启用或本地规则受策略限制"
        );
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_ALL)?;
        rule.SetName(&id).context("防火墙 SetName")?;
        rule.SetDescription(&BSTR::from(DESCRIPTION))
            .context("防火墙 SetDescription")?;
        rule.SetApplicationName(&BSTR::from(path))
            .context("防火墙 SetApplicationName")?;
        rule.SetDirection(NET_FW_RULE_DIR_OUT)
            .context("防火墙 SetDirection")?;
        rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
            .context("防火墙 SetProtocol")?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
            .context("防火墙 SetProfiles")?;
        rule.SetAction(NET_FW_ACTION_BLOCK)
            .context("防火墙 SetAction")?;
        rule.SetEnabled(VARIANT_TRUE).context("防火墙 SetEnabled")?;
        rules.Add(&rule).context("防火墙 Add")?;
        let r = lookup(&rules, &id)?.context("规则回读失败，请检查防火墙")?;
        ensure!(owned(&r, path)?, "检测到同名规则冲突，请在高级防火墙核对");
        if !complete(&r).unwrap_or(false) {
            rules.Remove(&id)?;
            bail!("规则不完整，已撤销")
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unsafe() {
        for p in [
            r"\\server\path\app.exe",
            r"C:\*.exe",
            r"C:\..\app.exe",
            r"C:\%windir%\x.exe",
            r"C:\ads:x.exe",
            "app.exe",
            r"C:\a.exe /b",
        ] {
            assert!(syntax(p).is_err(), "{p}");
        }
        for p in [
            r"C:\x\CoDeX.exe",
            r"D:\apps\ChatGPT\helper.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\tools\rustdesk.exe",
            r"D:\clash-win64.exe",
            r"C:\app\msrdc.exe",
            r"D:\vivo_remote_watch.exe",
        ] {
            assert!(protected(p), "{p}");
        }
        assert_eq!(name(r"C:\x.exe"), name(r"c:\X.Exe"));
        assert_ne!(name(r"C:\x.exe"), name(r"D:\x.exe"));
    }
}
