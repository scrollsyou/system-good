use rusqlite::Connection;
use serde_json::json;
use system_good::{Change, db::*, hash};
fn db() -> Connection {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(include_str!("../src/schema.sql")).unwrap();
    c
}
fn ch(key: &str, value: i64) -> Change {
    Change {
        key: key.into(),
        value,
    }
}
fn insert(c: &mut Connection, t: i64, v: i64) {
    let mut batch = Batch::new();
    batch.insert(
        (r"D:\Demo\demo.exe".into(), "external", "tcp"),
        Count {
            rx: v,
            tx: 1,
            opens: 1,
            samples: 0,
        },
    );
    flush(c, t, &batch, "etw", 0).unwrap();
}
#[test]
fn agent_cannot_expand_own_scope() {
    let mut c = db();
    let client = hash(&pair(&mut c, 30, true).unwrap());
    let plan = propose(&mut c, &client, ch("agent_limit", 3)).unwrap()["plan"]
        .as_i64()
        .unwrap();
    decide(&mut c, plan, true).unwrap();
    assert_eq!(access(&c, &client, false).unwrap(), 3);
    assert!(propose(&mut c, &client, ch("agent_limit", 4)).is_err());
}
#[test]
fn silent_defaults() {
    let c = db();
    assert_eq!(get(&c, "retention").unwrap(), 180);
    assert_eq!(get(&c, "enabled").unwrap(), 1);
    assert!(access(&c, "", false).is_err());
    assert_eq!(pending(&c).unwrap()["grant"], json!(null));
}
#[test]
fn calendar_retention_and_compaction() {
    let mut c = db();
    let t = now() / DAY * DAY;
    for (age, rx) in [(180, 64), (179, 1), (7, 2), (6, 4), (0, 8)] {
        insert(&mut c, t - age * DAY, rx)
    }
    insert(&mut c, t - 7 * DAY + 7200, 16);
    cleanup(&c, t).unwrap();
    cleanup(&c, t).unwrap();
    let q = usage(&c, 180, true, 0, false, 0).unwrap();
    assert_eq!(q["rows"][0]["rx"], 31);
    assert_eq!(q["rows"][0]["app"], "demo.exe");
    let q = usage(&c, 180, false, 0, true, 0).unwrap();
    assert_eq!(q["rows"].as_array().unwrap().len(), 4);
    assert_eq!(q["rows"][1]["period"], 3600);
    assert_eq!(q["rows"][2]["period"], 86400);
    assert_eq!(q["rows"][2]["rx"], 18);
    assert!(!q.to_string().contains("demo"));
    change(&mut c, ch("retention", 1), 1).unwrap();
    assert_eq!(
        usage(&c, 180, false, 0, false, 0).unwrap()["rows"][0]["rx"],
        8
    );
}
#[test]
fn paused_writes_and_bad_values() {
    let mut c = db();
    change(&mut c, ch("enabled", 0), 1).unwrap();
    insert(&mut c, now(), 100);
    assert_eq!(usage(&c, 7, true, 0, false, 0).unwrap()["rows"], json!([]));
    for item in [
        ch("retention", 0),
        ch("retention", 731),
        ch("shell", 1),
        ch("enabled", 3),
        ch("interval", 5),
    ] {
        assert!(change(&mut c, item, 2).is_err());
    }
    assert!(
        serde_json::from_value::<Change>(json!({"key":"enabled","value":1,"approved":true}))
            .is_err()
    );
    assert!(usage(&c, -1, true, 0, false, 0).is_err());
}
#[test]
fn permission_replacement_expiry_and_revocation() {
    let mut c = db();
    let a = hash(&pair(&mut c, 3, false).unwrap());
    assert_eq!(access(&c, &a, false).unwrap(), 3);
    assert!(propose(&mut c, &a, ch("enabled", 0)).is_err());
    let b = hash(&pair(&mut c, 3, true).unwrap());
    assert!(access(&c, &a, false).is_err());
    let id = propose(&mut c, &b, ch("enabled", 0)).unwrap()["plan"]
        .as_i64()
        .unwrap();
    revoke(&mut c).unwrap();
    assert!(access(&c, &b, false).is_err());
    assert!(decide(&mut c, id, true).is_err());
    let k = hash(&pair(&mut c, 3, true).unwrap());
    c.execute("UPDATE access SET until=0", []).unwrap();
    assert!(access(&c, &k, false).is_err());
}
#[test]
fn stale_rejected_and_replayed_proposals() {
    let mut c = db();
    let k = hash(&pair(&mut c, 7, true).unwrap());
    let request = |c: &mut Connection| {
        propose(c, &k, ch("interval", 120)).unwrap()["plan"]
            .as_i64()
            .unwrap()
    };
    let rejected = request(&mut c);
    decide(&mut c, rejected, false).unwrap();
    assert!(decide(&mut c, rejected, true).is_err());
    let expired = request(&mut c);
    c.execute("UPDATE plan SET until=0", []).unwrap();
    assert!(decide(&mut c, expired, true).is_err());
    let a = request(&mut c);
    let b = request(&mut c);
    assert_eq!(get(&c, "interval").unwrap(), 30);
    decide(&mut c, a, true).unwrap();
    assert_eq!(get(&c, "interval").unwrap(), 120);
    assert!(decide(&mut c, a, true).is_err());
    assert!(decide(&mut c, b, true).is_err());
    assert!(change(&mut c, ch("enabled", 0), 1).is_err());
    assert_eq!(audit(&c).unwrap()[0]["actor"], "agent+local");
}
#[test]
fn pagination_and_disabled_role() {
    let mut c = db();
    let mut data = Batch::new();
    for i in 0..101 {
        data.insert(
            (format!("item{i}"), "lan", "tcp"),
            Count {
                samples: 1,
                ..Default::default()
            },
        );
    }
    flush(&mut c, now(), &data, "tcp_sample", 0).unwrap();
    assert_eq!(usage(&c, 7, false, 0, false, 0).unwrap()["more"], true);
    assert_eq!(
        usage(&c, 7, false, 0, false, 1).unwrap()["rows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(usage(&c, 7, false, 0, false, -1).is_err());
}
#[test]
fn desktop_paging_search_and_detail() {
    let mut c = db();
    let mut batch = Batch::new();
    for i in 0..137 {
        batch.insert(
            (format!(r"D:\应用\A{i:03}.EXE"), "external", "tcp"),
            Count {
                samples: 1,
                ..Default::default()
            },
        );
    }
    flush(&mut c, now(), &batch, "tcp_sample", 0).unwrap();
    let query = |offset, search: &str| {
        usage_window(
            &c,
            7,
            true,
            0,
            false,
            Window {
                offset,
                limit: 8,
                search,
            },
        )
        .unwrap()
    };
    assert_eq!(query(0, "")["total"], 137);
    assert_eq!(query(136, "")["rows"].as_array().unwrap().len(), 1);
    assert_eq!(query(0, "a136.exe")["rows"][0]["app"], "A136.EXE");
    assert_eq!(query(0, "%")["total"], 0);
    assert_eq!(query(0, "应用")["total"], 137);
    assert!(
        usage_window(
            &c,
            7,
            true,
            0,
            false,
            Window {
                offset: 0,
                limit: 0,
                search: ""
            }
        )
        .is_err()
    );
    for i in 0..130 {
        insert(&mut c, now() - 3600 * i, 1);
    }
    let id = c
        .query_row(
            r"SELECT id FROM app WHERE path='D:\Demo\demo.exe'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap();
    let page = usage_window(
        &c,
        7,
        true,
        id,
        true,
        Window {
            offset: 120,
            limit: 8,
            search: "",
        },
    )
    .unwrap();
    assert_eq!(page["total"], 130);
    assert_eq!(page["rows"].as_array().unwrap().len(), 8);
    assert_eq!(page["more"], true);
}
