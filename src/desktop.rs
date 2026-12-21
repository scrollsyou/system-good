use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use std::{path::Path, process::Command, sync::mpsc, thread};
use system_good::{self as sg, db};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::WindowBuilder,
};
use wry::{NewWindowResponse, WebContext, WebViewBuilder};

fn number(v: &Value, key: &str) -> Result<i64> {
    v[key].as_i64().ok_or_else(|| anyhow::anyhow!("参数错误"))
}
fn start_worker(c: &rusqlite::Connection) -> Result<()> {
    if db::get(c, "enabled")? == 1 {
        Command::new(std::env::current_exe()?)
            .arg("--record")
            .spawn()?;
    }
    Ok(())
}
fn dispatch(dir: &Path, v: &Value, smoke: bool) -> Result<Value> {
    let mut c = db::open(dir)?;
    let op = v["op"].as_str().unwrap_or("");
    if smoke
        && ![
            "state",
            "usage",
            "updates",
            "updates_verify",
            "pause_calendar",
            "pause_summary",
            "login_status",
            "startup",
            "firewall",
            "review_system",
            "promotions",
            "audit",
            "pending",
        ]
        .contains(&op)
    {
        bail!("只读测试")
    }
    match op {
        "state" => {
            let size = |s| std::fs::metadata(dir.join(s)).map(|m| m.len()).unwrap_or(0);
            return Ok(
                json!({"config":db::settings(&c)?,"health":db::health(&c,730)?,"folder":dir,"size":size("history.db")+size("history.db-wal"),"capabilities":sg::capabilities(),"access":db::pending(&c)?}),
            );
        }
        "usage" => {
            return db::usage_window(
                &c,
                number(v, "days")?,
                true,
                v["app"].as_i64().unwrap_or(0),
                v["series"] == true,
                db::Window {
                    offset: v["offset"].as_i64().unwrap_or(0),
                    limit: v["limit"].as_i64().unwrap_or(100),
                    search: v["search"].as_str().unwrap_or(""),
                },
            );
        }
        "startup" | "updates" | "security" | "promotions" => return sg::review(op),
        "pause_calendar" => return sg::system::pause_calendar(),
        "pause_summary" => return sg::system::pause_summary(),
        "login_status" => return Ok(json!(sg::login::status())),
        "updates_verify" => return sg::update_check::verify(&c, 7),
        "firewall" => return sg::firewall::inspect(true),
        "review_system" => return sg::proposals::preview(&c, v),
        "apply_system" => return sg::proposals::execute(&mut c, v),
        "audit" => return db::audit(&c),
        "pending" => return db::pending(&c),
        "open" => sg::system::open_panel(v["panel"].as_str().unwrap_or(""))?,
        "pair" => {
            let secret = db::pair(&mut c, number(v, "days")?, v["plan"] == true)?;
            let exe = std::env::current_exe()?.with_file_name("system-good-mcp.exe");
            return Ok(
                json!({"mcpServers":{"system-good":{"command":exe,"env":{"SYSTEM_GOOD_KEY":secret}}}}),
            );
        }
        "revoke" => db::revoke(&mut c)?,
        "change" => {
            let ch: sg::Change = serde_json::from_value(v["change"].clone())?;
            db::change(&mut c, ch, number(v, "revision")?)?;
            start_worker(&c)?;
        }
        "decide" => {
            db::decide(&mut c, number(v, "id")?, v["approve"] == true)?;
            start_worker(&c)?
        }
        "retry" => start_worker(&c)?,
        _ => bail!("无效操作"),
    }
    Ok(json!(true))
}
pub fn run(dir: &Path, smoke: bool) -> Result<()> {
    let guard = sg::lock_ui(dir)?;
    let mut c = db::open(dir)?;
    let tx = c.transaction()?;
    db::cleanup(&tx, db::now())?;
    tx.commit()?;
    if !smoke {
        start_worker(&c)?
    }
    drop(c);
    let events = EventLoopBuilder::<String>::with_user_event().build();
    let viewport = if smoke {
        match std::env::var("SG_SMOKE_SIZE").as_deref() {
            Ok("small") => (720., 540.),
            Ok("medium") => (960., 660.),
            Ok("large") => (1440., 900.),
            _ => (1176., 780.),
        }
    } else {
        (1176., 780.)
    };
    let window = WindowBuilder::new()
        .with_title("System Good  ·  系统管理")
        .with_visible(!smoke)
        .with_inner_size(LogicalSize::new(viewport.0, viewport.1))
        .with_min_inner_size(LogicalSize::new(720., 540.))
        .build(&events)?;
    let mut context = WebContext::new(Some(dir.join("WebView2")));
    let proxy = events.create_proxy();
    let (sender, rx) = mpsc::sync_channel::<String>(32);
    let folder = dir.to_path_buf();
    thread::spawn(move || {
        for s in rx {
            let Ok(v) = serde_json::from_str::<Value>(&s) else {
                continue;
            };
            if smoke {
                let _ = std::fs::write(folder.join("ui-stage.txt"), v["op"].to_string());
            }
            if smoke && v["op"] == "result" {
                let _ = std::fs::write(folder.join("ui-test.json"), v.to_string());
                let _ = proxy.send_event("exit".into());
                break;
            }
            let Some(id) = v["n"].as_u64() else { continue };
            let reply = match dispatch(&folder, &v, smoke) {
                Ok(data) => json!({"n":id,"ok":true,"data":data}),
                Err(error) => json!({"n":id,"ok":false,"error":error.to_string()}),
            };
            if proxy.send_event(reply.to_string()).is_err() {
                break;
            }
        }
    });
    let html = include_str!("ui.html")
        .replace("/*STYLE*/", include_str!("ui.css"))
        .replace("/*CODE*/", include_str!("ui.js"))
        .replace("__SMOKE__", if smoke { "true" } else { "false" });
    let boot = std::sync::atomic::AtomicBool::new(true);
    let log = dir.join("ui-phase.txt");
    if smoke {
        let deadline = events.create_proxy();
        thread::spawn(move || {
            thread::sleep(std::time::Duration::from_secs(25));
            let _ = deadline.send_event("exit".into());
        });
    }
    let web = WebViewBuilder::new_with_web_context(&mut context)
        .with_html(html)
        .with_devtools(false)
        .with_navigation_handler(move |url| {
            if smoke {
                let _ = std::fs::write(&log, url.chars().take(26).collect::<String>());
            }
            boot.swap(false, std::sync::atomic::Ordering::Relaxed)
                && (url == "about:blank" || url.starts_with("data:text/html"))
        })
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_ipc_handler(move |r| {
            if r.body().len() <= 4096 {
                let _ = sender.try_send(r.body().clone());
            }
        })
        .build(&window)?;
    ensure!(dir.exists(), "数据目录不可用");
    events.run(move |event, _, flow| {
        let _keep_alive = (&window, &context, &guard);
        *flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *flow = ControlFlow::Exit,
            Event::UserEvent(s) if smoke && s == "exit" => *flow = ControlFlow::Exit,
            Event::UserEvent(s) => {
                let _ = web.evaluate_script(&format!("window.reply({s})"));
            }
            _ => {}
        }
    });
}
