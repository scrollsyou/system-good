#![windows_subsystem = "windows"]
mod desktop;
use system_good as sg;
fn run() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--renew-pause") {
        return sg::rolling::run_scheduled();
    }
    if std::env::args().nth(1).as_deref() == Some("--confirm-system") {
        return sg::controls::confirm_admin(&std::env::args().nth(2).unwrap_or_default());
    }
    let dir = sg::directory()?;
    match std::env::args().nth(1).as_deref() {
        Some("--record") => sg::capture::record(&dir, false),
        Some("--smoke-ui") => desktop::run(&dir, true),
        Some("--sample-once") => sg::capture::record(&dir, true),
        None => desktop::run(&dir, false),
        _ => anyhow::bail!("未知启动选项"),
    }
}
fn main() {
    if let Err(e) = run() {
        if std::env::args().len() == 1
            || std::env::args().nth(1).as_deref() == Some("--confirm-system")
        {
            use windows_sys::Win32::UI::WindowsAndMessaging::*;
            let msg: Vec<u16> = format!("未能完成操作。\n{e}\0").encode_utf16().collect();
            unsafe {
                MessageBoxW(
                    std::ptr::null_mut(),
                    msg.as_ptr(),
                    windows_sys::core::w!("System Good"),
                    MB_OK | MB_ICONERROR,
                );
            }
        }
        std::process::exit(1)
    }
}
