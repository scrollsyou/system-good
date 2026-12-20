//! Read existing Windows Update traces only. Never create a session or request a search.
use crate::db::{self, DAY};
use anyhow::{Result, ensure};
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap, os::windows::ffi::OsStrExt, path::Path, ptr::null, time::UNIX_EPOCH,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NO_MORE_ITEMS, GetLastError},
    System::{Diagnostics::Etw::*, EventLog::*},
};

const WU: &str = "9482f4b4-e343-43b6-b170-9a65bc822c77";
const STORE: &str = "855e8a7c-ecb4-4ca3-b045-1dfa50104289";
const MAX_FILES: usize = 48;
#[derive(Default)]
struct Scan {
    start: i64,
    background: bool,
    wu: bool,
    completed: bool,
}
#[derive(Default)]
struct Evidence {
    from: i64,
    until: i64,
    scans: HashMap<String, Scan>,
    limited: bool,
    files: usize,
    failed: usize,
    events: Events,
}
#[derive(Default, Serialize)]
struct Events {
    windows: Counts,
    defender: Counts,
    store: Counts,
    other: Counts,
}
#[derive(Default, Serialize)]
struct Counts {
    downloaded: usize,
    installed: usize,
    failed: usize,
    last_install: Option<i64>,
}
fn between<'a>(s: &'a str, a: &str, b: &str) -> Option<&'a str> {
    Some(s.split_once(a)?.1.split_once(b)?.0)
}
impl Evidence {
    fn trace(&mut self, t: i64, line: &str) {
        if !(self.from..=self.until).contains(&t) {
            return;
        }
        let Some((body, id)) = line.trim().rsplit_once("(cV = ") else {
            return;
        };
        let Some(id) = id
            .strip_suffix(')')
            .filter(|s| !s.is_empty() && s.len() <= 256)
        else {
            return;
        };
        let body = body.trim();
        if let Some(who) = body.strip_prefix("* START * Finding updates CallerId = ") {
            if self.scans.len() >= 4096 {
                self.limited = true;
                return;
            }
            // Only the Windows orchestrator can contribute a background Windows Update check.
            if who.split_whitespace().next() == Some("MoUpdateOrchestrator") {
                self.scans.insert(
                    id.into(),
                    Scan {
                        start: t,
                        ..Default::default()
                    },
                );
            } else {
                self.scans.remove(id);
            }
        } else if let Some(scan) = self.scans.get_mut(id) {
            if t < scan.start {
                return;
            }
            if body.starts_with("Online = ") {
                scan.background = body.starts_with("Online = Yes; Interactive = No;");
            } else if let Some(service) = between(body, "ServiceID = {", "}") {
                scan.wu = service.eq_ignore_ascii_case(WU);
            } else if body.starts_with("* END * Finding updates CallerId = MoUpdateOrchestrator,") {
                scan.completed = body.ends_with("Exit code = 0x00000000");
            }
        }
    }
    fn event(&mut self, xml: &str) -> Option<()> {
        let time = chrono::DateTime::parse_from_rfc3339(between(xml, "SystemTime='", "'")?)
            .ok()?
            .timestamp();
        if !(self.from..=self.until).contains(&time) {
            return Some(());
        }
        let id = between(xml, "<EventID>", "</EventID>")?;
        let title = between(xml, "Name='updateTitle'>", "<")
            .unwrap_or("")
            .to_ascii_lowercase();
        let service = between(xml, "Name='serviceGuid'>{", "}").unwrap_or("");
        let counts = if service.eq_ignore_ascii_case(STORE)
            || title.as_bytes().get(12) == Some(&b'-')
                && title.as_bytes()[..12].iter().all(u8::is_ascii_alphanumeric)
                && title.contains('.')
        {
            &mut self.events.store
        } else if title.contains("defender") || title.contains("kb2267602") {
            &mut self.events.defender
        } else if title.contains("windows 11")
            && !title.contains(".net")
            && [
                "cumulative",
                "累积更新",
                "累计更新",
                "安全更新",
                "security update",
                "feature update",
                "功能更新",
            ]
            .iter()
            .any(|s| title.contains(s))
        {
            &mut self.events.windows
        } else {
            &mut self.events.other
        };
        match id {
            "19" => {
                counts.installed += 1;
                counts.last_install = counts.last_install.max(Some(time))
            }
            "20" => counts.failed += 1,
            "41" => counts.downloaded += 1,
            _ => return None,
        }
        Some(())
    }
    fn summary(&self, after_change: bool) -> Value {
        let mut scans: Vec<_> = self
            .scans
            .values()
            .filter(|s| s.background && s.wu)
            .collect();
        scans.sort_unstable_by_key(|s| std::cmp::Reverse(s.start));
        let total = scans.len();
        let completed = scans.iter().filter(|s| s.completed).count();
        let latest = scans.first().map(|s| s.start);
        let recent: Vec<_> = scans
            .iter()
            .take(64)
            .map(|s| json!({"utc":s.start,"completed":s.completed}))
            .collect();
        json!({"from":self.from,"until":self.until,"after_change":after_change,"files":self.files,
          "partial":self.limited||self.failed>0||self.files==0||self.scans.is_empty(),
          "failed_sources":self.failed,"background_checks":total,"completed":completed,"last_check":latest,
          "recent_checks":recent,"events":self.events,"verdict":if total>0{"background_observed"}else{"inconclusive"}})
    }
}

// ProcessTrace calls this synchronously on the reading thread. The borrowed state
// and each record remain alive through the callback. ETL data may be unaligned.
unsafe extern "system" fn on_record(p: *mut EVENT_RECORD) {
    let Some(e) = (unsafe { p.as_ref() }) else {
        return;
    };
    if e.UserContext.is_null()
        || e.UserData.is_null()
        || e.UserDataLength % 2 != 0
        || e.EventHeader.ProviderId.data1 != 0x0b7a6f19
        || e.EventHeader.ProviderId.data2 != 0x47c4
        || e.EventHeader.ProviderId.data3 != 0x454e
        || e.EventHeader.ProviderId.data4 != [0x8c, 0x5c, 0xe8, 0x68, 0xd6, 0x37, 0xe4, 0xd8]
    {
        return;
    }
    let state = unsafe { &mut *e.UserContext.cast::<Evidence>() };
    let t = e.EventHeader.TimeStamp / 10_000_000 - 11_644_473_600;
    if !(state.from..=state.until).contains(&t) {
        return;
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(e.UserData.cast::<u8>(), e.UserDataLength as usize) };
    if !matches!(bytes.first(), Some(b'*' | b'O' | b'S' | b' ')) {
        return;
    }
    let units = bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect::<Vec<_>>();
    let s = String::from_utf16_lossy(&units);
    state.trace(t, s.trim_end_matches('\0'));
}
fn read_file(path: &Path, state: &mut Evidence) -> bool {
    let mut name = path
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect::<Vec<_>>();
    let mut log = EVENT_TRACE_LOGFILEW {
        LogFileName: name.as_mut_ptr(),
        Context: std::ptr::from_mut(state).cast(),
        ..Default::default()
    };
    log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
    log.Anonymous2.EventRecordCallback = Some(on_record);
    unsafe {
        let h = OpenTraceW(&mut log);
        if h.Value == u64::MAX {
            return false;
        }
        let result = ProcessTrace(&h, 1, null(), null());
        CloseTrace(h);
        result == 0
    }
}
fn traces(state: &mut Evidence) -> Result<()> {
    let folder = crate::system::sys()?.join(r"..\Logs\WindowsUpdate");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let e = entry?;
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.starts_with("windowsupdate.")
            || !name.ends_with(".etl")
            || !e.file_type()?.is_file()
        {
            continue;
        }
        let m = e.metadata()?;
        let modified = m.modified()?.duration_since(UNIX_EPOCH)?.as_secs() as i64;
        if modified >= state.from {
            files.push((modified, e.path(), m.len()));
        }
    }
    files.sort();
    let mut bytes = 0;
    let mut recent = Vec::new();
    for (_, path, size) in files.into_iter().rev() {
        if recent.len() >= MAX_FILES || size > 64 * 1024 * 1024 - bytes {
            state.limited = true;
            break;
        }
        bytes += size;
        recent.push(path);
    }
    for path in recent.iter().rev() {
        if read_file(path, state) {
            state.files += 1
        } else {
            state.failed += 1
        }
    }
    Ok(())
}

struct Handle(EVT_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            EvtClose(self.0);
        }
    }
}
fn events(state: &mut Evidence, channel: &str, ids: &str) -> Result<()> {
    let start = chrono::DateTime::from_timestamp(state.from, 0)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%S.000Z");
    let query = format!(
        "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and ({ids}) and TimeCreated[@SystemTime >= '{start}']]]"
    );
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
    let result = unsafe {
        EvtQuery(
            0,
            wide(channel).as_ptr(),
            wide(&query).as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    ensure!(result != 0);
    let result = Handle(result);
    let mut buf = vec![0u16; 32768];
    for _ in 0..2048 {
        let (mut item, mut n) = (0, 0);
        if unsafe { EvtNext(result.0, 1, &mut item, 1000, 0, &mut n) } == 0 {
            ensure!(unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS);
            return Ok(());
        }
        let item = Handle(item);
        let (mut used, mut fields) = (0, 0);
        let ok = unsafe {
            EvtRender(
                0,
                item.0,
                EvtRenderEventXml,
                (buf.len() * 2) as u32,
                buf.as_mut_ptr().cast(),
                &mut used,
                &mut fields,
            )
        };
        if ok == 0
            || used as usize > buf.len() * 2
            || state
                .event(&String::from_utf16_lossy(&buf[..used as usize / 2]))
                .is_none()
        {
            state.limited = true;
        }
    }
    state.limited = true;
    Ok(())
}
fn window(c: &Connection, days: i64, now: i64) -> Result<(i64, bool)> {
    ensure!(days > 0);
    let floor = (now / DAY - days.min(7) + 1) * DAY;
    let action:Option<i64>=c.query_row("SELECT MAX(utc) FROM audit WHERE utc BETWEEN ? AND ? AND action IN ('system.disable_updates','system.restore_updates','system.restrict_update_service','system.restore_update_service')",[floor,now],|r|r.get(0))?;
    Ok((action.unwrap_or(floor), action.is_some()))
}
pub fn verify(c: &Connection, days: i64) -> Result<Value> {
    let until = db::now();
    let (from, after_change) = window(c, days, until)?;
    let mut state = Evidence {
        from,
        until,
        ..Default::default()
    };
    if traces(&mut state).is_err() {
        state.failed += 1
    }
    for (channel, ids) in [
        ("System", "EventID=19 or EventID=20"),
        (
            "Microsoft-Windows-WindowsUpdateClient/Operational",
            "EventID=41",
        ),
    ] {
        if events(&mut state, channel, ids).is_err() {
            state.failed += 1
        }
    }
    Ok(state.summary(after_change))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn correlate_by_activity_and_exclude_other_sources() {
        let mut s = Evidence {
            from: 12,
            until: 50,
            ..Default::default()
        };
        for (key, t, who, service, flags) in [
            (
                "early",
                11,
                "MoUpdateOrchestrator",
                WU,
                "Yes; Interactive = No",
            ),
            ("a", 13, "MoUpdateOrchestrator", WU, "Yes; Interactive = No"),
            (
                "b",
                14,
                "MoUpdateOrchestrator",
                STORE,
                "Yes; Interactive = No",
            ),
            ("c", 15, "Defender", WU, "Yes; Interactive = No"),
            ("d", 16, "MoUpdateOrchestrator", WU, "No; Interactive = No"),
            (
                "e",
                17,
                "MoUpdateOrchestrator",
                WU,
                "Yes; Interactive = Yes",
            ),
        ] {
            s.trace(
                t,
                &format!("* START * Finding updates CallerId = {who}  Id = 2 (cV = {key})"),
            );
            s.trace(t, &format!("ServiceID = {{{service}}} (cV = {key})"));
            s.trace(t, &format!("Online = {flags}; (cV = {key})"));
        }
        s.trace(20,"* END * Finding updates CallerId = MoUpdateOrchestrator, Id = 2, Exit code = 0x00000000 (cV = b)");
        let r = s.summary(true);
        assert_eq!(r["completed"], 0);
        assert_eq!(r["background_checks"], 1);
        assert_eq!(r["last_check"], 13);
        assert_eq!(r["recent_checks"], json!([{"utc":13,"completed":false}]));
        s.trace(21,"* END * Finding updates CallerId = MoUpdateOrchestrator, Id = 2, Exit code = 0x00000000 (cV = a)");
        assert_eq!(s.summary(true)["completed"], 1);
        assert_eq!(
            Evidence::default().summary(false)["verdict"],
            "inconclusive"
        );
    }
    #[test]
    fn distinguish_downloads_and_installations() {
        let mut s = Evidence {
            until: 100,
            ..Default::default()
        };
        for (id, title) in [
            (41, "Windows 11 累积更新"),
            (19, "KB2267602"),
            (19, "9NRZT3Q9R3DL-Microsoft.WindowsAppRuntime.2"),
            (20, "Unknown"),
        ] {
            s.event(&format!("<EventID>{id}</EventID><TimeCreated SystemTime='1970-01-01T00:00:12Z'/><Data Name='updateTitle'>{title}</Data>")).unwrap();
        }
        assert_eq!(s.events.windows.downloaded, 1);
        assert_eq!(s.events.windows.installed, 0);
        assert_eq!(s.events.defender.installed, 1);
        assert_eq!(s.events.store.installed, 1);
        assert_eq!(s.events.other.failed, 1);
        assert!(!s.summary(false).to_string().contains("AppRuntime"));
    }
    #[test]
    fn respects_grant_and_last_success() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE audit(utc INTEGER,action TEXT); INSERT INTO audit VALUES(123,'system.disable_updates'),(124,'system.restrict_update_service.failed'),(125,'system.block');").unwrap();
        assert_eq!(window(&c, 2, DAY + 5).unwrap(), (123, true));
        assert_eq!(window(&c, 1, DAY + 5).unwrap(), (DAY, false));
        assert!(window(&c, 0, DAY).is_err());
    }
    #[test]
    #[ignore = "Reads existing Windows Update logs without triggering a search"]
    fn read_local_log() -> Result<()> {
        let c = Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE audit(utc INTEGER,action TEXT);")?;
        let data = verify(&c, 2)?;
        println!("{data}");
        ensure!(data["files"].as_u64().unwrap() > 0);
        Ok(())
    }
}
