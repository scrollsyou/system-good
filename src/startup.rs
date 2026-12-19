use crate::{
    controls::{com, protected},
    hash,
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};
use windows::{
    Win32::{
        Foundation::{VARIANT_FALSE, VARIANT_TRUE},
        System::{Com::*, Services::*, TaskScheduler::*, Variant::VARIANT},
        UI::Shell::*,
    },
    core::{BSTR, HSTRING, Interface, PCWSTR},
};
use winreg::{RegKey, RegValue, enums::*};

enum Source {
    Run {
        from: String,
        to: String,
        value: RegValue,
    },
    Task(IRegisteredTask),
    File {
        from: PathBuf,
        to: PathBuf,
    },
    Service {
        command: String,
        impact: &'static str,
    },
    Locked(&'static str),
}
struct Item {
    name: String,
    kind: &'static str,
    machine: bool,
    enabled: bool,
    id: String,
    src: Source,
}
impl Item {
    fn new(
        name: String,
        kind: &'static str,
        machine: bool,
        enabled: bool,
        fingerprint: &str,
        src: Source,
    ) -> Self {
        let id = hash(&format!(
            "{machine}:{kind}:{name:?}:{enabled}:{fingerprint}"
        ));
        Self {
            name,
            kind,
            machine,
            enabled,
            id,
            src,
        }
    }
    fn scope(&self) -> &'static str {
        if self.machine {
            "本机"
        } else {
            "当前用户"
        }
    }
    fn editable(&self) -> bool {
        !matches!(self.src, Source::Locked(_))
    }
    fn row(&self) -> Value {
        let reason = match &self.src {
            Source::Locked(reason) => *reason,
            Source::Service { impact, .. } => *impact,
            _ => "",
        };
        json!({"reason":reason,"name":self.name,"kind":self.kind,"scope":self.scope(),"enabled":self.enabled,"id":self.id,"editable":self.editable()})
    }
}
fn root(machine: bool) -> RegKey {
    RegKey::predef(if machine {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    })
}
const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
fn run_rows(h: &RegKey, machine: bool, out: &mut Vec<Item>) {
    for (key, kind) in [
        (RUN, "Run"),
        (
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "Run 32",
        ),
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "RunOnce",
        ),
    ] {
        let saved = format!(r"SOFTWARE\SystemGood\DisabledStartup\{kind}");
        for (from, to, enabled) in [(key, saved.as_str(), true), (saved.as_str(), key, false)] {
            if !enabled && kind == "RunOnce" {
                continue;
            }
            let Ok(k) = h.open_subkey(from) else { continue };
            for (name, raw) in k.enum_values().flatten() {
                let signature = format!("{:?}{:?}", raw.vtype, raw.bytes);
                let writable = kind != "RunOnce"
                    && !name.is_empty()
                    && matches!(raw.vtype, REG_SZ | REG_EXPAND_SZ)
                    && !protected(&name)
                    && !protected(&raw.to_string());
                let src = if writable {
                    Source::Run {
                        from: from.into(),
                        to: to.into(),
                        value: raw,
                    }
                } else {
                    Source::Locked(if kind == "RunOnce" {
                        "一次性启动项可能用于完成安装或系统维护。"
                    } else if protected(&name) || protected(&raw.to_string()) {
                        "检测到受保护的程序名或启动命令。"
                    } else {
                        "启动项名称或注册表值类型无法安全恢复。"
                    })
                };
                out.push(Item::new(name, kind, machine, enabled, &signature, src));
            }
        }
    }
}
fn absent(k: &RegKey, n: &str) -> bool {
    k.get_raw_value(n)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}
fn move_value(h: &RegKey, from: &str, to: &str, n: &str, v: &RegValue) -> Result<()> {
    let src = h.open_subkey_with_flags(from, KEY_QUERY_VALUE | KEY_SET_VALUE)?;
    ensure!(src.get_raw_value(n)? == *v, "自启项已变化，请刷新");
    let dst = h
        .create_subkey_with_flags(to, KEY_QUERY_VALUE | KEY_SET_VALUE)?
        .0;
    ensure!(absent(&dst, n), "同名项已存在，已停止操作");
    dst.set_raw_value(n, v)?;
    ensure!(
        dst.get_raw_value(n)? == *v && src.get_raw_value(n)? == *v,
        "内容校验失败，已保留两份"
    );
    if let Err(e) = src.delete_value(n) {
        if src.get_raw_value(n)? == *v && dst.get_raw_value(n)? == *v {
            dst.delete_value(n)?;
        }
        return Err(e.into());
    }
    ensure!(
        absent(&src, n) && dst.get_raw_value(n)? == *v,
        "操作回读失败，请复核备份"
    );
    Ok(())
}

fn task_item(t: IRegisteredTask) -> Result<Option<Item>> {
    unsafe {
        let name = t.Path()?.to_string();
        let def = t.Definition()?;
        let triggers = def.Triggers()?;
        let mut n = 0;
        triggers.Count(&mut n)?;
        let mut login = false;
        for i in 1..=n {
            let mut trigger = TASK_TRIGGER_TYPE2::default();
            triggers.get_Item(i)?.Type(&mut trigger)?;
            if matches!(trigger, TASK_TRIGGER_BOOT | TASK_TRIGGER_LOGON) {
                login = true;
            }
        }
        if !login {
            return Ok(None);
        }
        let xml = t.Xml()?.to_string();
        let actions = def.Actions()?;
        actions.Count(&mut n)?;
        let mut writable = n == 1 && !protected(&name);
        if writable {
            if let Ok(exec) = actions.get_Item(1)?.cast::<IExecAction>() {
                let mut p = BSTR::new();
                exec.Path(&mut p)?;
                let full = p.to_string();
                let p = full.trim_matches('"');
                let mut args = BSTR::new();
                exec.Arguments(&mut args)?;
                writable = p.to_lowercase().ends_with(".exe")
                    && Path::new(p).is_absolute()
                    && !p.starts_with('\\')
                    && !protected(p)
                    && !protected(&args.to_string());
            } else {
                writable = false;
            }
        }
        let enabled = t.Enabled()?.as_bool();
        let src = if writable {
            Source::Task(t)
        } else {
            Source::Locked(if n != 1 {
                "计划任务有多个操作或无独立程序，不能单独开关。"
            } else {
                "任务涉及受保护组件，或无法核实独立的本地 EXE 路径。"
            })
        };
        Ok(Some(Item::new(
            name,
            "登录或开机任务",
            true,
            enabled,
            &xml,
            src,
        )))
    }
}
fn tasks(folder: &ITaskFolder, out: &mut Vec<Item>, depth: usize) -> Result<()> {
    unsafe {
        let entries = folder.GetTasks(0)?;
        for i in 1..=entries.Count()? {
            if let Ok(t) = entries.get_Item(&VARIANT::from(i))
                && let Ok(Some(item)) = task_item(t)
            {
                out.push(item);
            }
        }
        if depth < 4 {
            let dirs = folder.GetFolders(0)?;
            for i in 1..=dirs.Count()? {
                let child = dirs.get_Item(&VARIANT::from(i))?;
                if !child.Name()?.to_string().eq_ignore_ascii_case("Microsoft") {
                    let _ = tasks(&child, out, depth + 1);
                }
            }
        }
        Ok(())
    }
}
fn task_rows(out: &mut Vec<Item>) -> Result<()> {
    unsafe {
        let sched: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let empty = VARIANT::default();
        sched.Connect(&empty, &empty, &empty, &empty)?;
        tasks(&sched.GetFolder(&BSTR::from(r"\"))?, out, 0)
    }
}

fn startup_folder(machine: bool) -> Result<PathBuf> {
    let id = if machine {
        FOLDERID_CommonStartup
    } else {
        FOLDERID_Startup
    };
    unsafe {
        let p = SHGetKnownFolderPath(&id, KF_FLAG_DEFAULT, None)?;
        let s = p.to_string();
        CoTaskMemFree(Some(p.0.cast()));
        Ok(s?.into())
    }
}
fn link_target(p: &Path) -> Result<String> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        let file: IPersistFile = link.cast()?;
        let path = HSTRING::from(p.as_os_str());
        file.Load(PCWSTR(path.as_ptr()), STGM_READ)?;
        let mut buf = [0u16; 2048];
        link.GetPath(&mut buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)?;
        let target =
            String::from_utf16(&buf[..buf.iter().position(|&x| x == 0).unwrap_or(buf.len())])?;
        ensure!(!target.is_empty(), "无法读取快捷方式");
        Ok(target)
    }
}
fn safe_folder(p: &Path) -> bool {
    p.is_absolute()
        && !p.to_string_lossy().starts_with('\\')
        && p.ancestors().all(|dir| {
            std::fs::symlink_metadata(dir)
                .is_ok_and(|m| m.is_dir() && m.file_attributes() & 0x400 == 0)
        })
}
fn files(dir: &Path, machine: bool, out: &mut Vec<Item>) -> Result<()> {
    let backup = dir
        .parent()
        .context("无法定位启动文件夹")?
        .join("SystemGood.Disabled.v1");
    for (from, to, enabled) in [
        (dir, backup.as_path(), true),
        (backup.as_path(), dir, false),
    ] {
        if !safe_folder(from) {
            continue;
        }
        for f in std::fs::read_dir(from)?.flatten() {
            let meta = f.metadata()?;
            if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
                continue;
            }
            let name = f
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("文件名无效"))?;
            let n = name.to_lowercase();
            if n == "desktop.ini" {
                continue;
            }
            let p = f.path();
            let target = if n.ends_with(".lnk") && !protected(&name) {
                link_target(&p).unwrap_or_default()
            } else {
                n.clone()
            };
            let sig = format!("{target} {} {}", meta.last_write_time(), meta.file_size());
            let src = if !protected(&name)
                && !protected(&target)
                && target.to_lowercase().ends_with(".exe")
            {
                Source::File {
                    from: p,
                    to: to.join(&name),
                }
            } else {
                Source::Locked("启动文件受保护，或快捷方式无法解析为可管理的 EXE。")
            };
            out.push(Item::new(name, "启动目录", machine, enabled, &sig, src));
        }
    }
    Ok(())
}
fn move_file(from: &Path, to: &Path) -> Result<()> {
    let dir = to.parent().context("目录无效")?;
    if !dir.exists() {
        std::fs::create_dir(dir)?;
    }
    ensure!(
        safe_folder(dir) && safe_folder(from.parent().unwrap()) && !to.try_exists()?,
        "目录异常或同名文件已存在"
    );
    let src = HSTRING::from(from.as_os_str());
    let dst = HSTRING::from(to.as_os_str());
    unsafe {
        windows::Win32::Storage::FileSystem::MoveFileW(PCWSTR(src.as_ptr()), PCWSTR(dst.as_ptr()))?;
    }
    ensure!(!from.try_exists()? && to.is_file(), "移动后文件检查失败");
    Ok(())
}

fn ordinary(name: &str, image: &str) -> Option<&'static str> {
    let lower = image.to_lowercase();
    let file = lower
        .strip_prefix('"')
        .and_then(|s| s.split_once('"').map(|x| x.0))
        .unwrap_or(&lower);
    if !Path::new(file).is_absolute()
        || file.starts_with('\\')
        || file.contains("..")
        || protected(name)
        || protected(image)
    {
        return None;
    }
    match name {
        "vivoSyncService" if file.ends_with(r"\pcsuite\syncservice\vivosyncservice.exe") => {
            Some("可能影响 vivo 文件同步。")
        }
        "vivoesService" if file.ends_with(r"\pcsuite\vivoesservice\x64\vivoesservice_x64.exe") => {
            Some("可能影响 vivo 设备连接及协同功能。")
        }
        "Everything" if file.ends_with(r"\everything\everything.exe") => {
            Some("可能影响本机索引、文件搜索及使用它的应用。")
        }
        _ => None,
    }
}
fn reason(name: &str, image: &str, ty: u32, delayed: bool) -> &'static str {
    let value = format!("{name} {image}").to_lowercase();
    if [
        "rustdesk",
        "mstsc",
        "remote",
        "todesk",
        "sunlogin",
        "anydesk",
        "termservice",
        "teamviewer",
        "umrdp",
        "sessionenv",
    ]
    .iter()
    .any(|n| value.contains(n))
    {
        "远程访问组件。更改启动方式可能导致无法重新连接。"
    } else if [
        "codex", "openai", "chatgpt", "clash", "vpn", "proxy", "mihomo", "sangfor",
    ]
    .iter()
    .any(|n| value.contains(n))
    {
        "管理工具、代理或 VPN 组件。更改可能中断管理或网络连接。"
    } else if [
        "defender",
        "windefend",
        "msmpeng",
        "securityhealth",
        "mdcoresvc",
        "mpssvc",
        "antivirus",
        "bfe",
    ]
    .iter()
    .any(|n| value.contains(n))
    {
        "系统防护或安全服务，保持原启动方式。"
    } else if value.contains("googleupdater") || value.contains("edgeupdate") {
        "浏览器更新服务会提供安全修复。此版本不改它的启动方式。"
    } else if value.contains(r"\windows\")
        || value.contains("%systemroot%")
        || value.contains(r"\windowsapps\")
        || value.contains("wslservice")
    {
        "Windows 系统或托管组件，修改可能影响系统功能。"
    } else if ty != 16 {
        "共享进程或特殊类型服务，不能确认修改只影响一个应用。"
    } else if delayed {
        "延迟自动启动服务。暂不支持完整恢复延迟设置。"
    } else {
        "本版本尚未核实该服务的用途与恢复方式。可在 Windows 服务管理器中查看属性和依赖关系。"
    }
}
struct ServiceHandle(SC_HANDLE);
impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}
fn open_independent(name: &str, rights: u32) -> Result<ServiceHandle> {
    let n = HSTRING::from(name);
    unsafe {
        let mgr = ServiceHandle(OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT,
        )?);
        let svc = ServiceHandle(OpenServiceW(
            mgr.0,
            PCWSTR(n.as_ptr()),
            rights | SERVICE_ENUMERATE_DEPENDENTS,
        )?);
        let mut bytes = 0;
        let mut count = 0;
        ensure!(
            EnumDependentServicesW(svc.0, SERVICE_STATE_ALL, None, 0, &mut bytes, &mut count)
                .is_ok()
                && count == 0
                && bytes == 0,
            "存在依赖服务，或当前权限无法核实依赖关系"
        );
        Ok(svc)
    }
}
fn services(out: &mut Vec<Item>) -> Result<()> {
    let parent = root(true).open_subkey(r"SYSTEM\CurrentControlSet\Services")?;
    for name in parent.enum_keys().flatten() {
        let Ok(s) = parent.open_subkey(&name) else {
            continue;
        };
        let auto = match s.get_value::<u32, _>("Start") {
            Ok(2) => true,
            Ok(3)
                if matches!(
                    name.as_str(),
                    "vivoSyncService" | "vivoesService" | "Everything"
                ) =>
            {
                false
            }
            _ => continue,
        };
        let ty = s.get_value::<u32, _>("Type").unwrap_or_default();
        if ty & 0x30 == 0 {
            continue;
        }
        let image = s.get_value::<String, _>("ImagePath").unwrap_or_default();
        let delayed = s
            .get_value::<u32, _>("DelayedAutoStart")
            .unwrap_or_default()
            != 0;
        let src = if let Some(impact) = ordinary(&name, &image)
            && ty == 16
            && !delayed
        {
            if open_independent(&name, SERVICE_QUERY_CONFIG).is_ok() {
                Source::Service {
                    command: image.clone(),
                    impact,
                }
            } else {
                Source::Locked("存在依赖此组件的服务，或权限不足以核实依赖关系。")
            }
        } else {
            Source::Locked(reason(&name, &image, ty, delayed))
        };
        out.push(Item::new(name, "服务", true, auto, &image, src));
    }
    Ok(())
}
fn service_start(name: &str, image: &str, enable: bool) -> Result<()> {
    ensure!(ordinary(name, image).is_some(), "服务不支持更改");
    let svc = open_independent(name, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG)?;
    unsafe {
        let null = PCWSTR::null();
        let query = || -> Result<_> {
            let mut buf = [0usize; 1024];
            let raw = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            let mut needed = 0;
            QueryServiceConfigW(
                svc.0,
                Some(raw),
                std::mem::size_of_val(&buf) as u32,
                &mut needed,
            )?;
            ensure!(
                (*raw).dwServiceType.0 == 16 && (*raw).lpBinaryPathName.to_string()? == image,
                "服务类型或命令已变化，请刷新"
            );
            Ok((*raw).dwStartType)
        };
        let next = if enable {
            SERVICE_AUTO_START
        } else {
            SERVICE_DEMAND_START
        };
        ensure!(
            query()?
                == if enable {
                    SERVICE_DEMAND_START
                } else {
                    SERVICE_AUTO_START
                },
            "服务启动类型已变化"
        );
        ChangeServiceConfigW(
            svc.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            next,
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            null,
            null,
            None,
            null,
            null,
            null,
            null,
        )?;
        ensure!(query()? == next, "服务类型回读失败");
        Ok(())
    }
}
fn inventory() -> (Vec<Item>, bool, bool, bool) {
    let mut out = Vec::new();
    let mut folder_error = false;
    for machine in [false, true] {
        run_rows(&root(machine), machine, &mut out);
        folder_error |= startup_folder(machine)
            .and_then(|d| files(&d, machine, &mut out))
            .is_err();
    }
    let task_error = task_rows(&mut out).is_err();
    let service_error = services(&mut out).is_err();
    out.sort_by_key(|x| (!x.editable(), x.enabled));
    (out, task_error, service_error, folder_error)
}
pub fn list() -> Result<Value> {
    com(|| {
        let (items, t, s, f) = inventory();
        Ok(
            json!({"rows":items.iter().map(Item::row).collect::<Vec<_>>(),"tasks_unreadable":t,"services_unreadable":s,"folders_unreadable":f}),
        )
    })
}
fn find(id: &str, enable: bool) -> Result<Item> {
    let x = inventory()
        .0
        .into_iter()
        .find(|x| x.id == id)
        .context("此自启项已变化，请刷新")?;
    ensure!(
        x.editable() && x.enabled != enable,
        "该项目受保护或状态已变化"
    );
    Ok(x)
}
pub(crate) fn review(id: &str, enable: bool) -> Result<(String, bool)> {
    com(|| {
        let x = find(id, enable)?;
        let how = if matches!(x.src, Source::Service { .. }) {
            if enable {
                "服务将改为自动启动。"
            } else {
                "服务将改为手动启动，其他程序仍可按需启动它。"
            }
        } else if matches!(x.src, Source::Task(_)) {
            "这会更改该计划任务的全部触发器。"
        } else if enable {
            "将恢复之前备份的自启项。"
        } else {
            "将原始项移到同一范围的备份位置，可在本页恢复。"
        };
        Ok((
            format!(
                "{}自启 · {} · {}\n{}\n{}\n不会结束或启动当前进程。",
                if enable { "启用" } else { "关闭" },
                x.scope(),
                x.kind,
                x.name,
                if let Source::Service { impact, .. } = &x.src {
                    format!("{how}\n{impact}")
                } else {
                    how.into()
                }
            ),
            x.machine,
        ))
    })
}
pub(crate) fn apply(id: &str, enable: bool) -> Result<()> {
    com(|| {
        let x = find(id, enable)?;
        match x.src {
            Source::Run { from, to, value } => {
                move_value(&root(x.machine), &from, &to, &x.name, &value)
            }
            Source::File { from, to } => move_file(&from, &to),
            Source::Task(t) => unsafe {
                ensure!(t.Enabled()?.as_bool() != enable, "任务状态已变");
                t.SetEnabled(if enable { VARIANT_TRUE } else { VARIANT_FALSE })?;
                ensure!(t.Enabled()?.as_bool() == enable, "任务状态回读不符");
                Ok(())
            },
            Source::Service { command, .. } => service_start(&x.name, &command, enable),
            Source::Locked(_) => anyhow::bail!("受保护"),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Reads local Windows service states and previews supported actions, no changes"]
    fn inspect_service_choices() -> Result<()> {
        let mut rows = vec![];
        services(&mut rows)?;
        for item in &rows {
            if item.editable() {
                assert!(matches!(item.src, Source::Service { .. }));
                assert!(matches!(
                    item.name.as_str(),
                    "Everything" | "vivoSyncService" | "vivoesService"
                ));
                let text = review(&item.id, !item.enabled)?.0;
                assert!(text.contains(&item.name) && text.contains("可能影响"));
                println!("{} action reviewed, auto={}", item.name, item.enabled);
            } else {
                ensure!(!item.row()["reason"].as_str().unwrap_or_default().is_empty());
            }
        }
        println!(
            "{} services checked, {} eligible",
            rows.len(),
            rows.iter().filter(|s| s.editable()).count()
        );
        Ok(())
    }
    #[test]
    fn only_known_independent_services() {
        assert!(ordinary("Everything", r#""D:\Apps\Everything\Everything.exe" -svc"#).is_some());
        assert!(
            ordinary(
                "vivoesService",
                r"D:\Apps\pcsuite\vivoesService\x64\vivoesService_x64.exe"
            )
            .is_some()
        );
        for name in ["RustDesk", "Clash", "Codex", "WinDefend", "other"] {
            assert!(ordinary(name, r"D:\Apps\Everything\Everything.exe").is_none());
            assert!(!reason(name, "", 16, false).is_empty());
        }
        assert!(ordinary("Everything", r"C:\Windows\Everything\Everything.exe").is_none());
        assert!(ordinary("Everything", r"C:\app\other.exe").is_none());
    }
    #[test]
    fn reversible_run_and_conflict() {
        let h = crate::policy::hive();
        let k = h.create_subkey(RUN).unwrap().0;
        let raw = RegValue {
            vtype: REG_EXPAND_SZ,
            bytes: r"%LOCALAPPDATA%\测试 app.exe"
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect(),
        };
        k.set_raw_value("App", &raw).unwrap();
        let mut rows = vec![];
        run_rows(&h, false, &mut rows);
        let Source::Run { from, to, value } = &rows[0].src else {
            panic!()
        };
        move_value(&h, from, to, "App", value).unwrap();
        assert!(absent(&k, "App"));
        k.set_value("App", &"new").unwrap();
        assert!(move_value(&h, to, from, "App", value).is_err());
        assert_eq!(k.get_value::<String, _>("App").unwrap(), "new");
        k.delete_value("App").unwrap();
        move_value(&h, to, from, "App", value).unwrap();
        assert_eq!(k.get_raw_value("App").unwrap(), raw);
    }
    #[test]
    fn folder_move_no_overwrite() {
        let root = std::env::temp_dir().join(crate::token().unwrap());
        let dir = root.join("Startup");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("demo.exe");
        std::fs::write(&f, b"test").unwrap();
        let mut rows = vec![];
        files(&dir, false, &mut rows).unwrap();
        let Source::File { from, to } = &rows[0].src else {
            panic!()
        };
        move_file(from, to).unwrap();
        assert!(!f.exists());
        std::fs::write(&f, b"new").unwrap();
        assert!(move_file(to, from).is_err());
        std::fs::remove_file(&f).unwrap();
        move_file(to, from).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"test");
        std::fs::remove_dir_all(root).unwrap();
    }
}
