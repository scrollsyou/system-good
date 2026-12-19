//! A PID is reusable. Attribute a window only to an image whose verified
//! lifetime covers every event in it. The cache is discarded at each flush.
use std::{
    collections::BTreeMap,
    ptr::null,
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Storage::FileSystem::QueryDosDeviceW,
        System::{Diagnostics::Etw::*, Threading::*},
    },
    core::{GUID, w},
};

pub const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const UNKNOWN: &str = "[未归属]";
fn ticks(t: FILETIME) -> u64 {
    (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
}
pub fn now() -> u64 {
    116444736000000000
        + (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            / 100) as u64
}
struct Image {
    born: u64,
    until: u64,
    path: String,
}
fn live(pid: u32) -> Result<Image, &'static str> {
    let stamp = now();
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(if GetLastError() == ERROR_ACCESS_DENIED {
                "[未归属·访问受限]"
            } else {
                "[未归属·进程已退出或不可用]"
            });
        }
        let mut t = [FILETIME::default(); 4];
        let mut buf = [0u16; 4096];
        let mut n = buf.len() as u32;
        let ok = GetProcessTimes(h, &mut t[0], &mut t[1], &mut t[2], &mut t[3]) != 0
            && QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) != 0;
        CloseHandle(h);
        if !ok {
            return Err("[未归属·路径不可读]");
        }
        let path = String::from_utf16(&buf[..n as usize]).map_err(|_| "[未归属·路径不可读]")?;
        Ok(Image {
            born: ticks(t[0]),
            until: if ticks(t[1]) == 0 { stamp } else { ticks(t[1]) },
            path,
        })
    }
}
fn device_path(s: &str) -> Option<String> {
    if s.as_bytes().get(1..3) == Some(b":\\") {
        return Some(s.into());
    }
    if !s.starts_with(r"\Device\") {
        return None;
    }
    for c in b'A'..=b'Z' {
        let drive = [c as u16, b':' as u16, 0];
        let mut buf = [0u16; 512];
        if unsafe { QueryDosDeviceW(drive.as_ptr(), buf.as_mut_ptr(), buf.len() as _) } == 0 {
            continue;
        }
        let Some(n) = buf.iter().position(|&x| x == 0) else {
            continue;
        };
        if let Ok(prefix) = String::from_utf16(&buf[..n])
            && let Some(rest) = s.strip_prefix(&prefix)
            && rest.starts_with('\\')
        {
            return Some(format!("{}:{rest}", c as char));
        }
    }
    None
}
#[derive(Default)]
struct Span {
    first: u64,
    last: u64,
    checked: u64,
    reason: Option<&'static str>,
    image: Option<Image>,
    started: Option<Image>,
}
impl Span {
    fn observe(&mut self, t: u64) {
        if self.first == 0 || t < self.first {
            self.first = t
        }
        self.last = self.last.max(t);
    }
    fn resolve(&self) -> Option<&str> {
        [self.image.as_ref(), self.started.as_ref()]
            .into_iter()
            .flatten()
            .find(|x| x.born != 0 && x.born <= self.first && self.last <= x.until)
            .map(|x| x.path.as_str())
    }
}
#[derive(Default)]
pub struct Cache(BTreeMap<u32, Span>);
impl Cache {
    pub fn observe(&mut self, pid: u32, t: u64) {
        if matches!(pid, 0 | 4) || t == 0 {
            return;
        }
        let span = self.0.entry(pid).or_default();
        span.observe(t);
        // ETW delivers packets in batches. One lookup covers earlier events
        // from that process in the same batch, without a syscall per packet.
        if span.last <= span.checked {
            return;
        }
        span.checked = now();
        match live(pid) {
            Ok(img) => {
                span.checked = img.until.max(span.checked);
                span.image = Some(img);
                span.reason = None
            }
            Err(reason) => span.reason = Some(reason),
        }
    }
    pub fn name(&self, pid: u32) -> String {
        match pid {
            0 => "[未归属·无进程编号]".into(),
            4 => "[System]".into(),
            _ => match self.0.get(&pid) {
                None => UNKNOWN.into(),
                Some(span) => span
                    .resolve()
                    .or(span.reason)
                    .unwrap_or("[未归属·进程时段不匹配]")
                    .into(),
            },
        }
    }
    // Called only while ProcessTrace owns the record and UserData.
    pub unsafe fn lifecycle(&mut self, e: &EVENT_RECORD) {
        let id = e.EventHeader.EventDescriptor.Id;
        if !matches!(id, 1 | 2) {
            return;
        }
        let field = |name: *const u16, buf: &mut [u8]| {
            let prop = PROPERTY_DATA_DESCRIPTOR {
                PropertyName: name as u64,
                ArrayIndex: u32::MAX,
                Reserved: 0,
            };
            unsafe {
                TdhGetProperty(e, 0, null(), 1, &prop, buf.len() as u32, buf.as_mut_ptr()) == 0
            }
        };
        let mut p = [0; 4];
        let mut time = [0; 8];
        if !field(w!("ProcessID"), &mut p) || !field(w!("CreateTime"), &mut time) {
            return;
        }
        let pid = u32::from_le_bytes(p);
        let born = u64::from_le_bytes(time);
        if id == 2 {
            if let Some(span) = self.0.get_mut(&pid)
                && field(w!("ExitTime"), &mut time)
            {
                let end = u64::from_le_bytes(time);
                for x in [&mut span.started, &mut span.image].into_iter().flatten() {
                    if x.born == born && end >= born {
                        x.until = end;
                    }
                }
            }
        } else if self.0.len() < 4096 {
            let mut buf = [0u8; 4096];
            if !field(w!("ImageName"), &mut buf) {
                return;
            }
            let wide = buf
                .chunks_exact(2)
                .map(|x| u16::from_le_bytes([x[0], x[1]]))
                .take_while(|&c| c != 0)
                .collect::<Vec<_>>();
            if let Ok(s) = String::from_utf16(&wide)
                && let Some(path) = device_path(&s)
            {
                // A start event alone is not evidence that the process was
                // alive later. Require a matching exit time or a live query.
                self.0.entry(pid).or_default().started = Some(Image {
                    born,
                    until: 0,
                    path,
                })
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_assign_reused_or_unproven_pid() {
        let mut s = Span {
            started: Some(Image {
                born: 5,
                until: 0,
                path: "old.exe".into(),
            }),
            image: Some(Image {
                born: 21,
                until: 50,
                path: "new.exe".into(),
            }),
            ..Default::default()
        };
        s.observe(10);
        assert_eq!(s.resolve(), None);
        s.started.as_mut().unwrap().until = 20;
        assert_eq!(s.resolve(), Some("old.exe"));
        s.observe(22);
        assert_eq!(s.resolve(), None);
    }
    #[test]
    fn resolves_while_process_still_exists() {
        let mut c = Cache::default();
        let pid = std::process::id();
        c.observe(pid, now());
        assert!(c.name(pid).ends_with(".exe"));
        assert!(c.name(0).starts_with("[未归属"));
        assert_eq!(c.name(4), "[System]");
    }
}
