//! The only eligible service is a stopped, on-demand Windows Update service.
//! No stop/start, ACL changes, scheduled tasks or automatic enforcement.
use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use windows::{
    Win32::System::Services::*,
    core::{PCWSTR, w},
};
use winreg::{RegKey, enums::*};

const BACKUP: &str = r"SOFTWARE\SystemGood\UpdatePolicy";
const MARK: &str = "PreviousWuServiceStart";

#[derive(Copy, Clone)]
struct Snapshot {
    start: u32,
    stopped: bool,
    expected: bool,
}
trait Backend {
    fn query(&self) -> Result<Snapshot>;
    fn set_disabled(&self, disabled: bool) -> Result<()>;
}
struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}
impl Service {
    fn open(write: bool) -> Result<Self> {
        unsafe {
            let manager = Self(OpenSCManagerW(
                PCWSTR::null(),
                PCWSTR::null(),
                SC_MANAGER_CONNECT,
            )?);
            let access = SERVICE_QUERY_CONFIG
                | SERVICE_QUERY_STATUS
                | if write { SERVICE_CHANGE_CONFIG } else { 0 };
            Ok(Self(OpenServiceW(manager.0, w!("wuauserv"), access)?))
        }
    }
}
impl Backend for Service {
    fn query(&self) -> Result<Snapshot> {
        let mut buf = [0usize; 1024];
        let ptr = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut needed = 0;
        let mut status = SERVICE_STATUS::default();
        unsafe {
            QueryServiceConfigW(
                self.0,
                Some(ptr),
                std::mem::size_of_val(&buf) as u32,
                &mut needed,
            )?;
            QueryServiceStatus(self.0, &mut status)?;
            let config = &*ptr;
            let expected = format!(
                "{} -k netsvcs -p",
                crate::system::sys()?.join("svchost.exe").display()
            );
            Ok(Snapshot {
                start: config.dwStartType.0,
                stopped: status.dwCurrentState == SERVICE_STOPPED,
                expected: config.dwServiceType == SERVICE_WIN32_SHARE_PROCESS
                    && !config.lpBinaryPathName.is_null()
                    && config
                        .lpBinaryPathName
                        .to_string()?
                        .eq_ignore_ascii_case(&expected),
            })
        }
    }
    fn set_disabled(&self, disabled: bool) -> Result<()> {
        let none = PCWSTR::null();
        unsafe {
            ChangeServiceConfigW(
                self.0,
                ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                if disabled {
                    SERVICE_DISABLED
                } else {
                    SERVICE_DEMAND_START
                },
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                none,
                none,
                None,
                none,
                none,
                none,
                none,
            )?;
        }
        Ok(())
    }
}

fn inspect(root: &RegKey, svc: &impl Backend, managed: bool) -> Result<Value> {
    let saved = crate::policy::open(root, BACKUP)?
        .map(|key| crate::policy::read(&key, MARK))
        .transpose()?
        .flatten();
    let s = svc.query()?;
    let state = match (saved, s.start) {
        _ if !s.expected => "unsupported",
        (Some(3), 4) => "owned",
        (Some(3), 3) => "reset",
        (Some(_), _) => "conflict",
        (None, 4) => "external",
        _ if managed => "managed",
        (None, 3) if !s.stopped => "busy",
        (None, 3) => "available",
        _ => "unsupported",
    };
    Ok(json!({"state":state,"start":s.start,"stopped":s.stopped}))
}
pub(crate) fn status(managed: bool) -> Result<Value> {
    inspect(
        &RegKey::predef(HKEY_LOCAL_MACHINE),
        &Service::open(false)?,
        managed,
    )
}
pub(crate) fn review(restore: bool) -> Result<String> {
    let info = status(crate::policy::status()?["managed"] == true)?;
    Ok(match (restore,info["state"].as_str()){
        (true,Some("reset"))=>"Windows 更新服务已恢复为手动启动。仅清除本工具的服务备份标记，不修改服务配置。",
        (true,Some("owned"))=>"将 Windows Update（wuauserv）恢复为手动启动。系统可再次按需启动它。不会主动检查更新，关闭策略和暂停日期保持不变。",
        (false,Some("available"))=>"实验功能 · 仅将已停止的 Windows Update（wuauserv）从手动改为禁用。\n\n可能阻断手动检查、商店下载和安全修复，影响 Defender 通过 Windows Update 更新。Windows 可能重新启用服务。请及时恢复并核对安全更新。\n\n不终止进程，不删除缓存，不改其他服务或暂停日期。该功能尚未在真实系统完成写入验证。",
        _=>bail!("服务正在运行、受管理或配置已变化，请刷新后核对")
    }.into())
}
pub(crate) fn apply(restore: bool) -> Result<()> {
    let managed = crate::policy::status()?["managed"] == true;
    change(
        &RegKey::predef(HKEY_LOCAL_MACHINE),
        &Service::open(true)?,
        managed,
        restore,
    )
}
fn change(root: &RegKey, svc: &impl Backend, managed: bool, restore: bool) -> Result<()> {
    let state = inspect(root, svc, managed)?;
    let key = root
        .create_subkey_with_flags(BACKUP, KEY_QUERY_VALUE | KEY_SET_VALUE)?
        .0;
    if restore {
        ensure!(
            state["state"] == "owned" || state["state"] == "reset",
            "无法恢复其他程序的配置"
        );
        ensure!(
            inspect(root, svc, managed)? == state,
            "服务状态已变化，请重新确认"
        );
        if state["state"] == "owned" {
            svc.set_disabled(false)?
        }
        ensure!(
            inspect(root, svc, managed)?["state"] == "reset",
            "恢复回读失败，已保留备份"
        );
        key.delete_value(MARK)?;
    } else {
        ensure!(
            state["state"] == "available",
            "仅支持已停止且为手动启动的 Windows Update 服务"
        );
        key.set_value(MARK, &3u32)?;
        let ready = inspect(root, svc, managed)?;
        ensure!(
            ready["state"] == "reset" && ready["stopped"] == true,
            "配置已变化，未操作服务"
        );
        if let Err(e) = svc.set_disabled(true) {
            if inspect(root, svc, managed)?["state"] == "reset" {
                key.delete_value(MARK)?
            }
            return Err(e);
        }
        ensure!(
            inspect(root, svc, managed)?["state"] == "owned",
            "服务回读失败，请刷新核对"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Fake {
        start: Cell<u32>,
        busy: bool,
        fail: bool,
    }
    impl Backend for Fake {
        fn query(&self) -> Result<Snapshot> {
            Ok(Snapshot {
                start: self.start.get(),
                stopped: !self.busy,
                expected: true,
            })
        }
        fn set_disabled(&self, d: bool) -> Result<()> {
            ensure!(!self.fail);
            self.start.set(if d { 4 } else { 3 });
            Ok(())
        }
    }
    #[test]
    fn roundtrip_and_windows_reset() -> Result<()> {
        let root = crate::policy::hive();
        let mut s = Fake {
            start: Cell::new(3),
            busy: false,
            fail: false,
        };
        change(&root, &s, false, false)?;
        assert_eq!(s.start.get(), 4);
        assert!(change(&root, &s, false, false).is_err());
        s.fail = true;
        assert!(change(&root, &s, false, true).is_err());
        assert_eq!(inspect(&root, &s, false)?["state"], "owned");
        s.fail = false;
        change(&root, &s, true, true)?;
        assert_eq!(s.start.get(), 3);
        change(&root, &s, false, false)?;
        s.start.set(2);
        assert!(change(&root, &s, false, true).is_err());
        s.start.set(3);
        s.fail = true;
        assert_eq!(inspect(&root, &s, false)?["state"], "reset");
        change(&root, &s, false, true)?;
        assert_eq!(inspect(&root, &s, false)?["state"], "available");
        Ok(())
    }
    #[test]
    fn no_foreign_or_running_service_and_write_denied() -> Result<()> {
        let root = crate::policy::hive();
        let mut s = Fake {
            start: Cell::new(4),
            busy: false,
            fail: false,
        };
        assert!(change(&root, &s, false, true).is_err());
        for (mode, busy, managed) in [
            (4, false, false),
            (2, false, false),
            (3, true, false),
            (3, false, true),
        ] {
            s.start.set(mode);
            s.busy = busy;
            assert!(change(&root, &s, managed, false).is_err());
            assert_eq!(s.start.get(), mode);
        }
        s.fail = true;
        assert!(change(&root, &s, false, false).is_err());
        assert_eq!(inspect(&root, &s, false)?["state"], "available");
        Ok(())
    }
    #[test]
    #[ignore = "Read-only local service inspection"]
    fn inspect_local() -> Result<()> {
        println!("{}", status(false)?);
        Ok(())
    }
}
