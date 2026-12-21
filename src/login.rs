//! Independent, ordinary current-user login entry. Never launches the admin helper.
use crate::policy::open;
use anyhow::{Context, Result, ensure};
use winreg::{RegKey, enums::*};
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const NAME: &str = "System Good";
fn value() -> Result<String> {
    let exe = std::env::current_exe()?.with_file_name("system-good.exe");
    let path = exe.to_str().context("程序路径无法读取")?;
    ensure!(
        exe.is_file() && !path.starts_with(r"\\") && path.encode_utf16().count() <= 258,
        "请从本地固定目录运行 System Good"
    );
    Ok(format!("\"{path}\""))
}
fn inspect(root: &RegKey, expected: &str) -> Result<&'static str> {
    let Some(key) = open(root, RUN)? else {
        return Ok("off");
    };
    match key.get_value::<String, _>(NAME) {
        Ok(s) if s == expected => Ok("on"),
        Ok(_) => Ok("conflict"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok("off"),
        Err(e) => Err(e.into()),
    }
}
pub fn status() -> &'static str {
    value()
        .and_then(|v| inspect(&RegKey::predef(HKEY_CURRENT_USER), &v))
        .unwrap_or("unknown")
}
pub(crate) fn review(enable: bool) -> Result<String> {
    ensure!(
        status() == if enable { "off" } else { "on" },
        "登录项已变化或来自其他目录，请核对"
    );
    let cmd = value()?;
    Ok(if enable {
        format!(
            "登录当前 Windows 账户后打开 System Good。\n{cmd}\n沿用当前记录设置。此项独立于每日顺延任务，移动程序前请先关闭。"
        )
    } else {
        format!("移除当前用户登录项。\n{cmd}\n不会结束当前程序或停止已授权的顺延任务。")
    })
}
fn change(root: &RegKey, cmd: &str, enable: bool) -> Result<()> {
    let key = root
        .create_subkey_with_flags(RUN, KEY_QUERY_VALUE | KEY_SET_VALUE)?
        .0;
    ensure!(
        inspect(root, cmd)? == if enable { "off" } else { "on" },
        "同名项已变化"
    );
    if enable {
        key.set_value(NAME, &cmd)?
    } else {
        key.delete_value(NAME)?
    }
    ensure!(
        inspect(root, cmd)? == if enable { "on" } else { "off" },
        "登录项回读失败"
    );
    Ok(())
}
pub(crate) fn apply(enable: bool) -> Result<()> {
    change(&RegKey::predef(HKEY_CURRENT_USER), &value()?, enable)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isolated_login_only_removes_own_command() -> Result<()> {
        let r = crate::policy::hive();
        change(&r, "own", true)?;
        assert_eq!(inspect(&r, "other")?, "conflict");
        assert!(change(&r, "other", false).is_err());
        assert!(change(&r, "other", true).is_err());
        change(&r, "own", false)?;
        assert_eq!(inspect(&r, "own")?, "off");
        Ok(())
    }
}
