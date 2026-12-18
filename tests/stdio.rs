use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};
use system_good::{db, token};
#[test]
fn actual_stdio_session() {
    let dir = std::env::temp_dir().join(format!("sg-test-{}", token().unwrap()));
    let data = dir.join("data");
    fs::create_dir_all(&data).unwrap();
    let exe = dir.join("system-good-mcp.exe");
    fs::copy(env!("CARGO_BIN_EXE_system-good-mcp"), &exe).unwrap();
    let mut c = db::open(&data).unwrap();
    let mut sample = db::Batch::new();
    sample.insert(
        ("PRIVATE_PATH".into(), "external", "tcp"),
        db::Count {
            tx: 4,
            ..Default::default()
        },
    );
    db::flush(&mut c, db::now(), &sample, "etw", 0).unwrap();
    let denied = Command::new(&exe)
        .env_remove("SYSTEM_GOOD_KEY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    let mut child = Command::new(&exe)
        .env("SYSTEM_GOOD_KEY", db::pair(&mut c, 7, true).unwrap())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut id = 0;
    let mut request = |name: &str, args: Value| -> Value {
        id += 1;
        let req = match name {
            "initialize" => {
                json!({"jsonrpc":"2.0","id":id,"method":name,"params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"local-test","version":"1"}}})
            }
            "tools/list" => json!({"jsonrpc":"2.0","id":id,"method":name,"params":{}}),
            _ => {
                json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}})
            }
        };
        writeln!(stdin, "{req}").unwrap();
        let line = lines.next().unwrap().unwrap();
        assert!(!line.contains("PRIVATE_PATH"));
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], id);
        if name == "initialize" {
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","method":"notifications/initialized"})
            )
            .unwrap();
        }
        reply
    };
    assert!(request("initialize", json!({}))["result"]["capabilities"]["tools"].is_object());
    let tools = request("tools/list", json!({}));
    let tools = tools["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "usage_top"));
    assert!(!tools.iter().any(|t| t["name"] == "change_apply"));
    let usage = request("usage_top", json!({"days":7}));
    assert_eq!(usage["result"]["structuredContent"]["rows"][0]["tx"], 4);
    assert_eq!(
        request("usage_series", json!({"days":8}))["result"]["isError"],
        true
    );
    let req = request("change_plan", json!({"key":"retention","value":30}));
    let plan = req["result"]["structuredContent"]["plan"].as_i64().unwrap();
    assert_eq!(db::get(&c, "retention").unwrap(), 180);
    db::decide(&mut c, plan, true).unwrap();
    assert_eq!(
        request("change_status", json!({"id":plan}))["result"]["structuredContent"]["status"],
        "applied"
    );
    db::revoke(&mut c).unwrap();
    assert_eq!(
        request("settings_get", json!({}))["result"]["isError"],
        true
    );
    drop(stdin);
    assert!(child.wait().unwrap().success());
    drop(c);
    fs::remove_dir_all(&dir).unwrap();
}
