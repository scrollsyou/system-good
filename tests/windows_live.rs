//! Explicit opt-in tests. Run only in an authorized Windows 11 test environment.
use anyhow::{Context, Result, ensure};
use std::{
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use system_good::{controls::Action, firewall};

// Use the desktop review + confirmation + audit path, with an in-memory history database.
fn local_change(action: &Action) -> Result<()> {
    let mut store = rusqlite::Connection::open_in_memory()?;
    store.execute_batch(include_str!("../src/schema.sql"))?;
    let mut req = serde_json::json!({"action":action});
    let review = system_good::proposals::preview(&store, &req)?;
    ensure!(review["machine"] == true && review["key"] == action.key());
    req["token"] = review["token"].clone();
    system_good::proposals::execute(&mut store, &req)?;
    let history = system_good::db::audit(&store)?;
    ensure!(history[0]["key"] == format!("system.{}", action.key()));
    Ok(())
}
fn browse(browser: &str, online: bool) -> Result<()> {
    let dir = Path::new(browser).parent().unwrap();
    let profile = dir.join(system_good::token()?);
    let log = profile.with_extension("html");
    let trace = profile.with_extension("json");
    let mut proc = Command::new(browser)
        .args([
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--no-proxy-server",
            "--disable-quic",
        ])
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(format!("--log-net-log={}", trace.display()))
        .args(["--dump-dom", "https://example.com/"])
        .stdout(std::fs::File::create(&log)?)
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(35);
    while proc.try_wait()?.is_none() {
        if Instant::now() > deadline {
            let _ = proc.kill();
            let _ = proc.wait();
            anyhow::bail!("Chrome timeout")
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let html = std::fs::read_to_string(&log)?;
    let success = html.contains("<title>Example Domain</title>");
    let net: serde_json::Value = serde_json::from_reader(std::fs::File::open(&trace)?)?;
    let expected = net["constants"]["netError"]["ERR_NETWORK_ACCESS_DENIED"]
        .as_i64()
        .context("missing error constant")?;
    let codes = net["events"]
        .as_array()
        .context("events")?
        .iter()
        .filter_map(|v| v["params"]["net_error"].as_i64())
        .collect::<std::collections::BTreeSet<_>>();
    println!("NetLog errors = {codes:?}");
    let denied = html.contains("ERR_NETWORK_ACCESS_DENIED") || codes.contains(&expected);
    println!("Fresh Chrome profile: example domain={success}, ERR_NETWORK_ACCESS_DENIED={denied}");
    ensure!(
        if online {
            success && !denied
        } else {
            denied && !success
        },
        "unexpected response"
    );
    Ok(())
}
#[test]
#[ignore = "Temporarily adds one firewall rule for a disposable Chrome copy. Requires admin."]
fn chrome_outbound() -> Result<()> {
    let f = std::env::var("SG_TEST_BROWSER")?;
    let path = firewall::target(&f)?;
    ensure!(path.ends_with(r"\accept-browser\chrome.exe"));
    let listed = || -> Result<bool> {
        Ok(firewall::inspect(true)?["rules"]
            .as_array()
            .context("rules")?
            .iter()
            .any(|r| r["path"] == path))
    };
    ensure!(!listed()?, "test rule already exists");
    browse(&path, true)?;
    let block = Action::Block(path.clone());
    let undo = Action::Unblock(path.clone());
    let result = (|| -> Result<()> {
        local_change(&block)?;
        ensure!(listed()?);
        ensure!(block.execute().is_err());
        browse(&path, false)
    })();
    if listed()? {
        local_change(&undo)?;
    }
    ensure!(!listed()?);
    println!("Exact rule absent after cleanup");
    let final_probe = browse(&path, true);
    result?;
    final_probe
}

fn read_state(name: &str, enabled: bool) -> Result<String> {
    let data = system_good::startup::list()?;
    let row = data["rows"]
        .as_array()
        .context("rows")?
        .iter()
        .find(|r| r["name"] == name)
        .context("missing target")?;
    ensure!(
        row["editable"] == true && row["enabled"] == enabled,
        "unexpected startup state"
    );
    println!("{} enabled={enabled}", row["kind"]);
    Ok(row["id"].as_str().unwrap().into())
}

#[test]
#[ignore = "Temporarily toggles WPS logon task or vivoSyncService start type. Requires explicit consent + admin."]
fn startup_roundtrip() -> Result<()> {
    let name = std::env::var("SG_TEST_START")?;
    ensure!(
        name == "vivoSyncService"
            || name == r"\WpsWakeWnsLogonTask"
            || (name.starts_with(r"\WpsExternal_")
                && name.ends_with("_startup")
                && !name[1..].contains('\\'))
    );
    let id = read_state(&name, true)?;
    let disable = Action::DisableStart(id);
    local_change(&disable)?;
    let disabled = read_state(&name, false)?;
    let stale = disable.execute();
    local_change(&Action::EnableStart(disabled))?;
    read_state(&name, true)?;
    ensure!(stale.is_err(), "old request should fail");
    Ok(())
}

#[test]
#[ignore = "One temporary NoAutoUpdate write and restoration. Explicit separate authorization required."]
fn update_policy_roundtrip() -> Result<()> {
    use system_good::{policy::status, system::updates};
    ensure!(std::env::var("SG_TEST_POLICY").as_deref() == Ok("one-roundtrip"));
    let before = updates()?;
    let p = &before["policy"];
    ensure!(p["value"].is_null() && p["state"] == "available" && p["managed"] == false);
    println!("Before = {before}");
    let write = local_change(&Action::DisableUpdates);
    let during = updates();
    let owned = status()?["state"] == "owned";
    if owned {
        local_change(&Action::RestoreUpdates)?;
    }
    let after = updates()?;
    println!("After = {after}");
    write?;
    let during = during?;
    println!("During = {during}");
    ensure!(owned && during["policy"]["value"] == 1);
    ensure!(&after["policy"] == p);
    for k in ["expiration", "feature", "quality", "state"] {
        ensure!(
            before[k] == during[k] && before[k] == after[k],
            "calendar changed"
        );
    }
    Ok(())
}
