use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use winreg::{RegKey, enums::*};
const AU: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
const SAVED: &str = r"SOFTWARE\SystemGood\UpdatePolicy";
const KEY: &str = "NoAutoUpdate";
const MARK: &str = "PreviousNoAutoUpdate";

pub(crate) fn read(k: &RegKey, n: &str) -> Result<Option<u32>> {
    match k.get_value(n) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
pub(crate) fn open(root: &RegKey, key: &str) -> Result<Option<RegKey>> {
    match root.open_subkey(key) {
        Ok(k) => Ok(Some(k)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
const DRIVER_PATH: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
const DRIVER_KEY: &str = "ExcludeWUDriversInQualityUpdate";
const DRIVER_MARK: &str = "PreviousExcludeWUDrivers";
fn managed(root: &RegKey) -> Result<bool> {
    let Some(au) = open(root, AU)? else {
        return Ok(false);
    };
    Ok(read(&au, "UseWUServer")?.unwrap_or_default() != 0 || read(&au, "AUOptions")?.is_some())
}
fn state(current: Option<u32>, previous: Option<u32>, managed: bool) -> Value {
    let label = match (current, previous) {
        (Some(1), Some(0 | 1)) => "owned",
        (_, Some(_)) => "conflict",
        _ if managed => "managed",
        (None | Some(0), None) => "available",
        _ => "external",
    };
    json!({"state":label,"value":current,"managed":managed,"enforcement":"unverified"})
}
fn inspect(root: &RegKey) -> Result<Value> {
    let get = |path: &str, n: &str| -> Result<Option<u32>> {
        open(root, path)?
            .map(|k| read(&k, n))
            .transpose()
            .map(Option::flatten)
    };
    let managed = managed(root)?;
    let mut result = state(get(AU, KEY)?, get(SAVED, MARK)?, managed);
    result["drivers"] = state(
        get(DRIVER_PATH, DRIVER_KEY)?,
        get(SAVED, DRIVER_MARK)?,
        managed,
    );
    let edition = open(root, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")?
        .and_then(|k| k.get_value::<String, _>("EditionID").ok());
    result["edition"] = json!(edition);
    Ok(result)
}
// A legacy WUA report is a diagnostic signal, never proof of enforcement.
pub fn agent_report() -> Result<Value> {
    use windows::Win32::System::{
        Com::{CLSCTX_ALL, CoCreateInstance},
        UpdateAgent::{AutomaticUpdates, IAutomaticUpdates},
    };
    crate::controls::com(|| unsafe {
        let client: IAutomaticUpdates = CoCreateInstance(&AutomaticUpdates, None, CLSCTX_ALL)?;
        let settings = client.Settings()?;
        Ok(
            json!({"level":settings.NotificationLevel()?.0,"readonly":settings.ReadOnly()?.as_bool()}),
        )
    })
}
pub fn status() -> Result<Value> {
    inspect(&RegKey::predef(HKEY_LOCAL_MACHINE))
}
pub(crate) fn apply(restore: bool) -> Result<()> {
    change(&RegKey::predef(HKEY_LOCAL_MACHINE), restore)
}
fn change(root: &RegKey, restore: bool) -> Result<()> {
    write_setting(root, restore, false)
}
pub(crate) fn drivers(restore: bool) -> Result<()> {
    write_setting(&RegKey::predef(HKEY_LOCAL_MACHINE), restore, true)
}
fn write_setting(root: &RegKey, restore: bool, drivers: bool) -> Result<()> {
    let (path, key, marker) = if drivers {
        (DRIVER_PATH, DRIVER_KEY, DRIVER_MARK)
    } else {
        (AU, KEY, MARK)
    };
    let (au, _) = root.create_subkey_with_flags(path, KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    let (backup, _) = root.create_subkey_with_flags(SAVED, KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    let current = state(read(&au, key)?, read(&backup, marker)?, managed(root)?);
    let expected = if restore {
        ensure!(
            current["state"] == "owned",
            "策略已被其他程序修改，不能覆盖"
        );
        let prev = read(&backup, marker)?.context("没有原始配置")?;
        if prev == 0 {
            au.delete_value(key)?;
        } else {
            au.set_value(key, &0u32)?;
        }
        ensure!(
            read(&au, key)? == (prev == 1).then_some(0),
            "恢复回读失败，已保留备份"
        );
        backup.delete_value(marker)?;
        (prev == 1).then_some(0)
    } else {
        ensure!(current["state"] == "available", "已有更新策略，拒绝覆盖");
        let old = read(&au, key)?;
        ensure!(old.is_none() || old == Some(0), "检测到策略冲突");
        let mark = u32::from(old.is_some());
        backup.set_value(marker, &mark)?;
        ensure!(
            read(&backup, marker)? == Some(mark) && read(&au, key)? == old,
            "配置已变，请重新核对"
        );
        if let Err(error) = au.set_value(key, &1u32) {
            if read(&au, key)? == old {
                backup.delete_value(marker)?;
            }
            return Err(error.into());
        }
        Some(1)
    };
    ensure!(read(&au, key)? == expected, "写入校验失败");
    drop((au, backup));
    let result = inspect(root)?;
    let after = if drivers { &result["drivers"] } else { &result };
    ensure!(
        after["value"] == json!(expected) && (after["state"] == "owned") != restore,
        "策略回读不一致，请刷新"
    );
    Ok(())
}

#[cfg(test)]
pub(crate) fn hive() -> RegKey {
    let path = std::env::temp_dir().join(format!("sg-{}.hiv", crate::token().unwrap()));
    RegKey::load_app_key(path, true).unwrap()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isolated_policy_roundtrip() {
        let root = hive();
        let au = root.create_subkey(AU).unwrap().0;
        for prior in [None, Some(0u32)] {
            if let Some(x) = prior {
                au.set_value(KEY, &x).unwrap();
            }
            au.set_value("UseWUServer", &0u32).unwrap();
            change(&root, false).unwrap();
            assert_eq!(read(&au, KEY).unwrap(), Some(1));
            assert!(change(&root, false).is_err());
            change(&root, true).unwrap();
            assert_eq!(read(&au, KEY).unwrap(), prior);
            assert_eq!(read(&au, "UseWUServer").unwrap(), Some(0));
            assert!(change(&root, true).is_err());
        }
    }
    #[test]
    fn driver_policy_is_separate_and_reversible() -> Result<()> {
        let root = hive();
        let path = root.create_subkey(DRIVER_PATH)?.0;
        change(&root, false)?;
        for old in [None, Some(0u32)] {
            if let Some(v) = old {
                path.set_value(DRIVER_KEY, &v)?
            }
            write_setting(&root, false, true)?;
            assert_eq!(read(&path, DRIVER_KEY)?, Some(1));
            write_setting(&root, true, true)?;
            assert_eq!(read(&path, DRIVER_KEY)?, old);
            assert_eq!(inspect(&root)?["state"], "owned");
        }
        path.set_value(DRIVER_KEY, &1u32)?;
        assert!(write_setting(&root, true, true).is_err());
        assert!(write_setting(&root, false, true).is_err());
        change(&root, true)?;
        assert_eq!(read(&path, DRIVER_KEY)?, Some(1));
        Ok(())
    }
    #[test]
    fn refuses_foreign_policy() {
        let root = hive();
        let au = root.create_subkey(AU).unwrap().0;
        au.set_value("UseWUServer", &1u32).unwrap();
        assert!(change(&root, false).is_err());
        au.delete_value("UseWUServer").unwrap();
        au.set_value(KEY, &1u32).unwrap();
        assert!(change(&root, true).is_err());
        au.delete_value(KEY).unwrap();
        change(&root, false).unwrap();
        au.set_value(KEY, &0u32).unwrap();
        assert!(change(&root, true).is_err());
        assert_eq!(read(&au, KEY).unwrap(), Some(0));
    }
}
