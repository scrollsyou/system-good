#![windows_subsystem = "windows"]
mod desktop;
use system_good as sg;
fn run() -> anyhow::Result<()> {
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
        if std::env::args().len() == 1 {
            use windows_sys::Win32::UI::WindowsAndMessaging::*;
            let msg: Vec<u16> = format!("无法打开应用，请检查是否已运行，或目录是否可写。\n{e}\0")
                .encode_utf16()
                .collect();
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
