use crate::db::{self, Batch, Count};
use anyhow::{Result, bail, ensure};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::null,
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, AF_INET6},
        System::{Diagnostics::Etw::*, Threading::*},
    },
    core::GUID,
};

type Records = BTreeMap<(u32, &'static str, &'static str), Count>;
#[derive(Default)]
struct State {
    rows: Records,
    identities: crate::identity::Cache,
    lost: i64,
}
fn route(addr: IpAddr) -> &'static str {
    if addr.is_loopback() {
        return "loopback";
    }
    if addr.is_unspecified() || addr.is_multicast() {
        return "unknown";
    }
    match addr {
        IpAddr::V4(ip)
            if ip.is_private()
                || ip.is_link_local()
                || ip.is_broadcast()
                || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1])) =>
        {
            "lan"
        }
        IpAddr::V6(ip) if ip.is_unique_local() || ip.is_unicast_link_local() => "lan",
        IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() => {
            route(ip.to_ipv4_mapped().unwrap().into())
        }
        _ => "external",
    }
}
pub(crate) fn process(pid: u32) -> String {
    if pid == 4 {
        return "[System]".into();
    }
    // SAFETY: query-only handle, valid output buffer, closed before returning.
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !h.is_null() {
            let mut buf = [0u16; 4096];
            let mut n = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n);
            CloseHandle(h);
            if ok != 0 {
                return String::from_utf16_lossy(&buf[..n as usize]);
            }
        }
    }
    "[未归属]".into()
}
fn resolve(rows: Records, owner: impl Fn(u32) -> String) -> Batch {
    let mut paths = BTreeMap::new();
    let mut out = Batch::new();
    for ((pid, route, proto), count) in rows {
        let path = paths.entry(pid).or_insert_with(|| owner(pid));
        let r = out.entry((path.clone(), route, proto)).or_default();
        r.samples += count.samples;
        r.opens += count.opens;
        r.tx += count.tx;
        r.rx += count.rx;
    }
    out
}
fn table(family: u16, rows: &mut Records) -> Result<()> {
    let mut n = 65536u32;
    for _ in 0..4 {
        ensure!(n <= 32 * 1024 * 1024, "TCP 表过大");
        let mut b = vec![0u32; (n as usize).div_ceil(4)];
        // SAFETY: buffer is DWORD aligned, capacity is at least n bytes. Only read
        // rows after checking the table count against the allocation.
        let ret = unsafe {
            GetExtendedTcpTable(
                b.as_mut_ptr().cast(),
                &mut n,
                0,
                family as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        ensure!(ret == 0, "TCP {ret}");
        let count = b[0] as usize;
        let width = if family == AF_INET {
            size_of::<MIB_TCPROW_OWNER_PID>()
        } else {
            size_of::<MIB_TCP6ROW_OWNER_PID>()
        };
        ensure!(count <= ((b.len() - 1) * 4) / width, "TCP 表格式错误");
        for i in 0..count {
            let (state, pid, ip) = unsafe {
                let p = b.as_ptr().add(1).cast::<u8>().add(i * width);
                if family == AF_INET {
                    let v = p.cast::<MIB_TCPROW_OWNER_PID>().read_unaligned();
                    (
                        v.dwState,
                        v.dwOwningPid,
                        IpAddr::V4(Ipv4Addr::from(v.dwRemoteAddr.to_ne_bytes())),
                    )
                } else {
                    let v = p.cast::<MIB_TCP6ROW_OWNER_PID>().read_unaligned();
                    (
                        v.dwState,
                        v.dwOwningPid,
                        IpAddr::V6(Ipv6Addr::from(v.ucRemoteAddr)),
                    )
                }
            };
            if state == 5 && pid != 0 {
                rows.entry((pid, route(ip), "tcp")).or_default().samples += 1;
            }
        }
        return Ok(());
    }
    bail!("TCP 表变化过快")
}
pub fn snapshot() -> Result<Batch> {
    let stamp = crate::identity::now();
    let mut rows = Records::new();
    table(AF_INET, &mut rows)?;
    table(AF_INET6, &mut rows)?;
    let mut ids = crate::identity::Cache::default();
    for &(pid, _, _) in rows.keys() {
        ids.observe(pid, stamp);
    }
    Ok(resolve(rows, |pid| ids.name(pid)))
}

const PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
fn event(s: &mut State, id: u16, data: &[u8], time: u64) {
    let (v6, udp, op) = match id {
        10..=12 => (false, false, id - 10),
        26..=28 => (true, false, id - 26),
        42..=43 => (false, true, id - 42),
        58..=59 => (true, true, id - 58),
        _ => return,
    };
    let len = if v6 { 16 } else { 4 };
    if data.len() < 8 + 2 * len + 4 || s.rows.len() >= 8192 {
        s.lost += 1;
        return;
    }
    let pid = u32::from_le_bytes(data[..4].try_into().unwrap());
    s.identities.observe(pid, time);
    let size = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let addr = |offset| -> IpAddr {
        if v6 {
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&data[offset..offset + 16]).unwrap(),
            ))
        } else {
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&data[offset..offset + 4]).unwrap(),
            ))
        }
    };
    let a = route(addr(8));
    let b = route(addr(8 + len));
    let category = if a == "loopback" || b == "loopback" {
        "loopback"
    } else if a == "external" || b == "external" {
        "external"
    } else if a == "lan" && b == "lan" {
        "lan"
    } else {
        "unknown"
    };
    let c = s
        .rows
        .entry((pid, category, if udp { "udp" } else { "tcp" }))
        .or_default();
    match op {
        0 => c.tx += size as i64,
        1 => c.rx += size as i64,
        _ => c.opens += 1,
    }
}
unsafe extern "system" fn on_event(p: *mut EVENT_RECORD) {
    // SAFETY: ProcessTrace owns the event for the duration of this callback.
    // The worker owns an Arc<State> through CloseTrace and ProcessTrace return.
    let e = unsafe { &*p };
    let desc = e.EventHeader.EventDescriptor;
    let g = e.EventHeader.ProviderId;
    let matches_guid =
        |x: GUID| (g.data1, g.data2, g.data3, g.data4) == (x.data1, x.data2, x.data3, x.data4);
    let process_event = matches_guid(crate::identity::PROVIDER);
    if (!process_event && !matches_guid(PROVIDER))
        || e.UserContext.is_null()
        || e.UserData.is_null()
    {
        return;
    }
    let shared = unsafe { &*e.UserContext.cast::<Mutex<State>>() };
    if let Ok(mut lock) = shared.lock() {
        if process_event {
            unsafe {
                lock.identities.lifecycle(e);
            }
            return;
        }
        if desc.Version != 0 {
            lock.lost += 1;
            return;
        }
        event(
            &mut lock,
            desc.Id,
            unsafe { std::slice::from_raw_parts(e.UserData.cast(), e.UserDataLength as usize) },
            e.EventHeader.TimeStamp as u64,
        );
    }
}
#[repr(C)]
#[derive(Default)]
struct Properties {
    info: EVENT_TRACE_PROPERTIES,
    name: [u16; 32],
}
fn properties() -> Properties {
    let mut p = Properties::default();
    p.info.Wnode.BufferSize = size_of::<Properties>() as u32;
    p.info.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p.info.Wnode.ClientContext = 1;
    p.info.LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    p.info.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
    p.info.BufferSize = 64;
    p.info.MinimumBuffers = 4;
    p.info.MaximumBuffers = 32;
    p.info.FlushTimer = 2;
    p
}
pub struct Trace {
    handle: CONTROLTRACE_HANDLE,
    consumer: PROCESSTRACE_HANDLE,
    state: Arc<Mutex<State>>,
    worker: Option<JoinHandle<()>>,
    lost: u32,
}
impl Trace {
    pub fn start() -> Result<Self> {
        Self::named("SystemGood.Activity.v1")
    }
    fn named(session: &str) -> Result<Self> {
        let mut h = CONTROLTRACE_HANDLE::default();
        let mut name: Vec<u16> = session.encode_utf16().chain([0]).collect();
        let mut p = properties();
        // SAFETY: the name and trailing properties allocation satisfy the ETW ABI.
        // Never attach to or stop an already existing session.
        unsafe {
            let r = StartTraceW(&mut h, name.as_ptr(), &mut p.info);
            ensure!(r == 0, "StartTrace {r}");
            let mut trace = Self {
                handle: h,
                consumer: PROCESSTRACE_HANDLE { Value: u64::MAX },
                state: Arc::default(),
                worker: None,
                lost: 0,
            };
            let r = EnableTraceEx2(
                h,
                &PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                5,
                0,
                0,
                0,
                null(),
            );
            ensure!(r == 0, "EnableTrace {r}");
            // Optional process lifetime events for programs which exit before
            // the network buffer arrives. No command lines or arguments.
            EnableTraceEx2(
                h,
                &crate::identity::PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                4,
                0x10,
                0,
                0,
                null(),
            );
            let state = trace.state.clone();
            let mut file = EVENT_TRACE_LOGFILEW {
                LoggerName: name.as_mut_ptr(),
                Context: Arc::as_ptr(&state).cast_mut().cast(),
                ..Default::default()
            };
            file.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            file.Anonymous2.EventRecordCallback = Some(on_event);
            let consumer = OpenTraceW(&mut file);
            ensure!(consumer.Value != u64::MAX, "OpenTrace {}", GetLastError());
            trace.consumer = consumer;
            trace.worker = Some(thread::Builder::new().spawn(move || {
                ProcessTrace(&consumer, 1, null(), null());
                drop((state, name));
            })?);
            Ok(trace)
        }
    }
    pub fn drain(&mut self) -> Result<(Batch, i64)> {
        ensure!(
            !self.worker.as_ref().unwrap().is_finished(),
            "ETW 记录已中断"
        );
        let mut p = properties();
        let code =
            unsafe { ControlTraceW(self.handle, null(), &mut p.info, EVENT_TRACE_CONTROL_QUERY) };
        ensure!(code == 0, "ETW 查询失败");
        let total = p.info.EventsLost.saturating_add(p.info.RealTimeBuffersLost);
        let lost = total.saturating_sub(self.lost);
        self.lost = total;
        let state =
            std::mem::take(&mut *self.state.lock().map_err(|_| anyhow::anyhow!("采集失败"))?);
        Ok((
            resolve(state.rows, |pid| state.identities.name(pid)),
            state.lost + lost as i64,
        ))
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        let mut p = properties();
        unsafe {
            ControlTraceW(self.handle, null(), &mut p.info, EVENT_TRACE_CONTROL_STOP);
            if self.consumer.Value != u64::MAX {
                CloseTrace(self.consumer);
            }
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}
pub fn record(dir: &std::path::Path, once: bool) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let _guard = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .open(dir.join("recorder.lock"))?;
    let mut c = db::open(dir)?;
    let mut day = -1;
    let mut trace = None;
    let mut attempted = false;
    loop {
        if db::get(&c, "enabled")? == 0 {
            break;
        }
        let t = db::now();
        if day != t / db::DAY {
            let tx = c.transaction()?;
            db::cleanup(&tx, t)?;
            tx.commit()?;
            day = t / db::DAY;
        }
        if !attempted {
            trace = Trace::start().ok();
            attempted = true;
        }
        if once && trace.is_some() {
            thread::sleep(Duration::from_secs(4));
        }
        let (data, source, lost) = match trace.as_mut().map(Trace::drain) {
            Some(Ok((batch, lost))) => (batch, "etw", lost),
            _ => {
                trace = None;
                match snapshot() {
                    Ok(batch) => (batch, "tcp_sample", 0),
                    Err(_) => (Batch::new(), "unavailable", 1),
                }
            }
        };
        db::flush(&mut c, db::now(), &data, source, lost)?;
        if once {
            break;
        }
        let until = db::now() + db::get(&c, "interval")?.clamp(10, 120);
        while db::now() < until {
            thread::sleep(Duration::from_secs(2));
            if db::get(&c, "enabled")? == 0 {
                return Ok(());
            }
            if db::get(&c, "background")? == 0 && !crate::ui_present(dir) {
                return Ok(());
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixture_loopback() {
        if let Ok(port) = std::env::var("SG_LOOPBACK_PORT") {
            use std::io::Write;
            let mut s =
                std::net::TcpStream::connect(("127.0.0.1", port.parse::<u16>().unwrap())).unwrap();
            s.write_all(&[1u8; 1024]).unwrap();
        }
    }
    #[test]
    #[ignore = "Windows ETW permissions required. Sends 1 KiB only to a local listener."]
    fn short_lived_child() -> Result<()> {
        let mut trace = Trace::named(&format!("SG.Local.{}", std::process::id()))?;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let dir = std::env::temp_dir().join(crate::token()?);
        std::fs::create_dir_all(&dir)?;
        let exe = dir.join("fast-client.exe");
        std::fs::copy(std::env::current_exe()?, &exe)?;
        let mut child = std::process::Command::new(&exe)
            .env(
                "SG_LOOPBACK_PORT",
                listener.local_addr()?.port().to_string(),
            )
            .args(["--exact", "capture::tests::fixture_loopback"])
            .spawn()?;
        let pid = child.id();
        ensure!(child.wait()?.success());
        drop(listener);
        thread::sleep(Duration::from_secs(4));
        let path = trace.state.lock().unwrap().identities.name(pid);
        let (data, lost) = trace.drain()?;
        let matched = data.keys().any(|(p, scope, _)| {
            p.eq_ignore_ascii_case(exe.to_str().unwrap()) && *scope == "loopback"
        });
        std::fs::remove_file(&exe)?;
        std::fs::remove_dir(&dir)?;
        println!(
            "pid matched = {}, record matched = {matched}, events lost = {lost}",
            path.ends_with("fast-client.exe")
        );
        ensure!(matched, "short process did not match");
        Ok(())
    }
    #[test]
    fn network_scope() {
        for (ip, r) in [
            ("127.0.0.1", "loopback"),
            ("::1", "loopback"),
            ("::ffff:10.1.1.1", "lan"),
            ("192.168.2.3", "lan"),
            ("fd00::1", "lan"),
            ("1.1.1.1", "external"),
            ("0.0.0.0", "unknown"),
        ] {
            assert_eq!(route(ip.parse().unwrap()), r)
        }
    }
    #[test]
    fn events() {
        let mut s = State::default();
        let mut b = [0u8; 44];
        b[0] = 77;
        b[4] = 50;
        b[8] = 8;
        b[12] = 10;
        for id in [10, 11, 12, 42, 43, 44] {
            event(&mut s, id, &b, 0)
        }
        let c = &s.rows[&(77, "external", "tcp")];
        assert_eq!((c.tx, c.rx, c.opens), (50, 50, 1));
        assert_eq!(s.rows[&(77, "external", "udp")].rx, 50);
        event(&mut s, 11, &[], 0);
        assert_eq!(s.lost, 1);
    }
}
