//! The elevated schedule never runs code from the user's portable folder.
//! Interactive token of the enrolling administrator, no stored password.
use crate::{controls::com, rolling::Schedule};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows::{
    Win32::{
        System::{Com::*, TaskScheduler::*, Variant::VARIANT},
        UI::Shell::*,
    },
    core::{BSTR, Interface},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree},
    Security::{Authorization::*, *},
    Storage::FileSystem::CreateDirectoryW,
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};
const ARG: &str = "--renew-pause";
const IMAGE: &str = "system-good.exe";
fn account() -> Result<String> {
    unsafe {
        let mut handle = null_mut();
        ensure!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) != 0,
            "无法读取当前账户"
        );
        let mut buf = [0usize; 128];
        let mut len = 0;
        let ok = GetTokenInformation(
            handle,
            TokenUser,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut len,
        );
        CloseHandle(handle);
        ensure!(ok != 0, "无法读取用户标识");
        let token = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut sid = null_mut();
        ensure!(ConvertSidToStringSidW(token.User.Sid, &mut sid) != 0);
        let result = windows::core::PCWSTR(sid).to_string();
        LocalFree(sid.cast());
        Ok(result?)
    }
}
fn location(s: &Schedule) -> Result<PathBuf> {
    ensure!(s.id.len() == 32 && s.id.bytes().all(|x| x.is_ascii_hexdigit()));
    let root = unsafe {
        let p = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None)?;
        let path = p.to_string();
        CoTaskMemFree(Some(p.0.cast()));
        PathBuf::from(path?)
    };
    ensure!(
        root.is_absolute()
            && !root.starts_with(r"\\")
            && fs::symlink_metadata(&root)?.file_attributes() & 0x400 == 0,
        "Program Files 位置不受支持"
    );
    Ok(root.join(format!("SystemGood-Pause-{}", s.id)))
}
fn task_name(s: &Schedule) -> BSTR {
    BSTR::from(format!("System Good - Daily Pause - {}", s.id))
}
fn secure_create(path: &Path) -> Result<()> {
    let wide = path
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    unsafe {
        let mut acl = null_mut();
        ensure!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows_sys::core::w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"),
                1,
                &mut acl,
                null_mut()
            ) != 0,
            "无法创建受保护目录权限"
        );
        let attr = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: acl,
            bInheritHandle: 0,
        };
        let ok = CreateDirectoryW(wide.as_ptr(), &attr);
        let error = std::io::Error::last_os_error();
        LocalFree(acl);
        if ok == 0 {
            return Err(error.into());
        }
    }
    Ok(())
}
fn digest(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && meta.file_attributes() & 0x400 == 0 && meta.len() <= 64 * 1024 * 1024,
        "执行副本异常"
    );
    Ok(format!("{:x}", Sha256::digest(fs::read(path)?)))
}
pub(crate) fn source_digest() -> Result<String> {
    let exe = std::env::current_exe()?;
    ensure!(
        exe.file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(IMAGE)),
        "请在桌面端启用"
    );
    digest(&exe)
}
fn checked_image(s: &Schedule) -> Result<PathBuf> {
    let dir = location(s)?;
    let meta = fs::symlink_metadata(&dir)?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & 0x400 == 0,
        "执行目录异常"
    );
    let path = dir.join(IMAGE);
    ensure!(digest(&path)? == s.digest, "受保护的执行副本与原文件不符");
    Ok(path)
}
pub(crate) fn is_worker(s: &Schedule) -> Result<bool> {
    Ok(std::env::current_exe()? == checked_image(s)?)
}
fn xml(exe: &Path, sid: &str, day: chrono::NaiveDate) -> Result<String> {
    ensure!(sid.starts_with("S-1-") && sid[1..].bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    let exe = exe
        .to_str()
        .context("无效路径")?
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>System Good · 每日顺延已有的 Windows 更新暂停日期。在应用的暂停日历中可停止和移除。</Description></RegistrationInfo>
<Triggers>
<CalendarTrigger><StartBoundary>{day}T08:00:00</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>
<LogonTrigger><Enabled>true</Enabled><UserId>{sid}</UserId></LogonTrigger>
</Triggers>
<Principals><Principal id="Owner"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT2M</ExecutionTimeLimit></Settings>
<Actions Context="Owner"><Exec><Command>{exe}</Command><Arguments>{ARG}</Arguments></Exec></Actions></Task>"#
    ))
}
fn connect() -> Result<ITaskService> {
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let empty = VARIANT::default();
        service.Connect(&empty, &empty, &empty, &empty)?;
        Ok(service)
    }
}
fn folder() -> Result<ITaskFolder> {
    unsafe { Ok(connect()?.GetFolder(&BSTR::from(r"\"))?) }
}
fn find(folder: &ITaskFolder, s: &Schedule) -> Result<Option<IRegisteredTask>> {
    match unsafe { folder.GetTask(&task_name(s)) } {
        Ok(task) => Ok(Some(task)),
        Err(e) if e.code().0 as u32 == 0x80070002 => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn owns(def: &ITaskDefinition, exe: &Path) -> Result<bool> {
    unsafe {
        let actions = def.Actions()?;
        let mut count = 0;
        actions.Count(&mut count)?;
        if count != 1 {
            return Ok(false);
        }
        let exec: IExecAction = actions.get_Item(1)?.cast()?;
        let mut path = BSTR::new();
        let mut args = BSTR::new();
        exec.Path(&mut path)?;
        exec.Arguments(&mut args)?;
        Ok(Path::new(&path.to_string()) == exe && args == ARG)
    }
}
pub(crate) fn install(s: &Schedule) -> Result<()> {
    let dir = location(s)?;
    let path = dir.join(IMAGE);
    secure_create(&dir)?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    if let Err(e) = file
        .write_all(&fs::read(std::env::current_exe()?)?)
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&path);
        return Err(e.into());
    }
    drop(file);
    let path = checked_image(s)?;
    let sid = account()?;
    let definition = xml(&path, &sid, chrono::Local::now().date_naive())?;
    com(|| unsafe {
        let folder = folder()?;
        folder.RegisterTask(
            &task_name(s),
            &BSTR::from(definition),
            TASK_CREATE.0 | TASK_DONT_ADD_PRINCIPAL_ACE.0,
            &VARIANT::from(BSTR::from(sid)),
            &VARIANT::default(),
            TASK_LOGON_INTERACTIVE_TOKEN,
            &VARIANT::from(BSTR::from("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;AU)")),
        )?;
        Ok(())
    })
}
pub(crate) fn inspect(s: &Schedule) -> Result<&'static str> {
    com(|| unsafe {
        let Some(t) = find(&folder()?, s)? else {
            return Ok("missing");
        };
        if !owns(&t.Definition()?, &location(s)?.join(IMAGE))? {
            return Ok("conflict");
        }
        if !t.Enabled()?.as_bool() {
            return Ok("disabled");
        }
        if checked_image(s).is_err() {
            return Ok("file_error");
        }
        Ok("ready")
    })
}
pub(crate) fn remove(s: &Schedule) -> Result<()> {
    let dir = location(s)?;
    let path = dir.join(IMAGE);
    com(|| unsafe {
        let folder = folder()?;
        if let Some(t) = find(&folder, s)? {
            ensure!(owns(&t.Definition()?, &path)?, "任务已被修改，请核对");
            folder.DeleteTask(&task_name(s), 0)?;
            ensure!(find(&folder, s)?.is_none(), "计划任务移除失败");
        }
        Ok(())
    })?;
    if dir.try_exists()? {
        ensure!(
            fs::symlink_metadata(&dir)?.file_attributes() & 0x400 == 0,
            "目录已变化"
        );
        if path.try_exists()? {
            fs::remove_file(checked_image(s)?)?
        }
        fs::remove_dir(dir)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn task_is_visible_scoped_and_never_uses_portable_path() -> Result<()> {
        let x = xml(
            Path::new(r"C:\Program Files\A & B\system-good.exe"),
            "S-1-5-21-1",
            chrono::Local::now().date_naive(),
        )?;
        for part in [
            "A &amp; B",
            "<Hidden>false",
            "<WakeToRun>false",
            "InteractiveToken",
            "<LogonTrigger>",
            "<DaysInterval>1",
            "--renew-pause",
        ] {
            assert!(x.contains(part))
        }
        assert!(!x.contains("SYSTEM"));
        Ok(())
    }
    #[test]
    #[ignore = "Local Task Scheduler COM parse only, does not register or execute a task"]
    fn validate_local_definition() -> Result<()> {
        let exe = Path::new(r"C:\Program Files\SystemGood-Pause-test\system-good.exe");
        let definition = xml(exe, &account()?, chrono::Local::now().date_naive())?;
        com(|| unsafe {
            let task = connect()?.NewTask(0)?;
            task.SetXmlText(&BSTR::from(definition))?;
            ensure!(owns(&task, exe)?);
            Ok(())
        })
    }
}
