use crate::{Change, hash};
use anyhow::{Result, bail, ensure};
use chrono::Utc;
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path, time::Duration};

pub const DAY: i64 = 86400;
pub fn now() -> i64 {
    Utc::now().timestamp()
}
pub fn open(dir: &Path) -> Result<Connection> {
    let c = Connection::open(dir.join("history.db"))?;
    c.busy_timeout(Duration::from_secs(2))?;
    c.execute_batch(include_str!("schema.sql"))?;
    Ok(c)
}
pub fn get(c: &Connection, key: &str) -> Result<i64> {
    Ok(c.query_row("SELECT value FROM config WHERE key=?", [key], |r| r.get(0))?)
}
pub fn settings(c: &Connection) -> Result<Value> {
    let mut s = c.prepare("SELECT key,value FROM config")?;
    let fields = s
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
    Ok(json!(fields))
}
fn cutoff(days: i64, t: i64) -> i64 {
    (t / DAY - days + 1) * DAY
}
pub fn cleanup(c: &Connection, t: i64) -> Result<()> {
    let from = cutoff(get(c, "retention")?, t);
    c.execute("DELETE FROM activity WHERE bucket<?", [from])?;
    c.execute("DELETE FROM health WHERE utc<?", [from])?;
    let hour_limit = cutoff(7, t);
    c.execute("INSERT INTO activity
 SELECT (bucket/86400)*86400,86400,app,route,protocol,sum(tx),sum(rx),sum(opens),sum(samples),max(last)
 FROM activity WHERE period=3600 AND bucket<? GROUP BY 1,app,route,protocol
 ON CONFLICT DO UPDATE SET tx=tx+excluded.tx,rx=rx+excluded.rx,opens=opens+excluded.opens,samples=samples+excluded.samples,last=max(last,excluded.last)",[hour_limit])?;
    c.execute(
        "DELETE FROM activity WHERE period=3600 AND bucket<?",
        [hour_limit],
    )?;
    c.execute(
        "DELETE FROM app WHERE NOT EXISTS(SELECT 1 FROM activity WHERE activity.app=app.id)",
        [],
    )?;
    c.execute("DELETE FROM audit WHERE utc<?", [t - 180 * DAY])?;
    c.execute("DELETE FROM access WHERE until<=?", [t])?;
    c.execute("DELETE FROM plan WHERE until<?", [t - DAY])?;
    Ok(())
}
#[derive(Default, Clone, Debug)]
pub struct Count {
    pub tx: i64,
    pub rx: i64,
    pub opens: i64,
    pub samples: i64,
}
pub type Batch = BTreeMap<(String, &'static str, &'static str), Count>;
pub fn flush(c: &mut Connection, t: i64, data: &Batch, mode: &str, lost: i64) -> Result<()> {
    let tr = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if get(&tr, "enabled")? == 0 {
        return Ok(());
    }
    for ((path, route, protocol), v) in data {
        tr.execute(
            "INSERT INTO app(path) VALUES(?) ON CONFLICT DO NOTHING",
            [path],
        )?;
        tr.execute("INSERT INTO activity VALUES(?,3600,(SELECT id FROM app WHERE path=?),?,?,?,?,?,?,?)
 ON CONFLICT DO UPDATE SET tx=tx+excluded.tx,rx=rx+excluded.rx,opens=opens+excluded.opens,samples=samples+excluded.samples,last=max(last,excluded.last)",
 params![t/3600*3600,path,route,protocol,v.tx,v.rx,v.opens,v.samples,t])?;
    }
    tr.execute("INSERT INTO health VALUES (?,?,?) ON CONFLICT DO UPDATE SET lost=lost+excluded.lost,kind=excluded.kind",params![t,mode,lost])?;
    tr.commit()?;
    Ok(())
}
pub fn usage(
    c: &Connection,
    days: i64,
    local: bool,
    app: i64,
    series: bool,
    page: i64,
) -> Result<Value> {
    ensure!((0..=1000).contains(&page), "查询超出范围");
    usage_window(
        c,
        days,
        local,
        app,
        series,
        Window {
            offset: page * 100,
            limit: 100,
            search: "",
        },
    )
}
pub struct Window<'a> {
    pub offset: i64,
    pub limit: i64,
    pub search: &'a str,
}
pub fn usage_window(
    c: &Connection,
    days: i64,
    local: bool,
    app: i64,
    series: bool,
    window: Window<'_>,
) -> Result<Value> {
    let Window {
        offset,
        limit,
        search,
    } = window;
    ensure!(
        (1..=730).contains(&days)
            && (0..=2_000_000).contains(&offset)
            && app >= 0
            && (1..=100).contains(&limit)
            && search.len() <= 512,
        "查询超出范围"
    );
    let days = days.min(get(c, "retention")?);
    let from = cutoff(days, now());
    let mut q=c.prepare("SELECT a.id,a.path,route,protocol,sum(tx),sum(rx),sum(opens),sum(samples),max(last),
 CASE WHEN ?1 THEN bucket ELSE 0 END AS stamp,CASE WHEN ?1 THEN period ELSE 0 END AS grain, count(*) OVER ()
 FROM activity JOIN app a ON a.id=activity.app WHERE bucket>=?2 AND (?3=0 OR a.id=?3) AND (?5='' OR instr(lower(a.path),lower(?5))>0)
 GROUP BY a.id,route,protocol,stamp,grain ORDER BY stamp DESC,sum(rx)+sum(tx) DESC,sum(samples) DESC,a.id,route,protocol LIMIT ?6 OFFSET ?4")?;
    let mut total = 0i64;
    let rows=q.query_map(params![series,from,app,offset,search,limit],|r|{
 total=r.get(11)?;
 let id=r.get::<_,i64>(0)?;
 let mut row=json!({"id":id,"app":format!("app-{id}"),"route":r.get::<_,String>(2)?,"protocol":r.get::<_,String>(3)?,"tx":r.get::<_,i64>(4)?,"rx":r.get::<_,i64>(5)?,"opens":r.get::<_,i64>(6)?,"samples":r.get::<_,i64>(7)?,"last":r.get::<_,i64>(8)?,"utc":r.get::<_,i64>(9)?,"period":r.get::<_,i64>(10)?});
 let path=r.get::<_,String>(1)?;
 row["attributed"]=json!(!path.starts_with('['));
 if local {row["app"]=json!(path.rsplit('\\').next()); row["path"]=json!(path);}
 Ok(row)
 })?.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut result = json!({"days":days,"rows":rows,"more":total>offset+limit,"page":offset/limit});
    if local {
        result["total"] = json!(total);
    }
    Ok(result)
}
pub fn health(c: &Connection, days: i64) -> Result<Value> {
    let from = cutoff(days.min(get(c, "retention")?), now());
    let mut q=c.prepare("SELECT kind,min(utc),max(utc),count(*),sum(lost) FROM health WHERE utc>=? GROUP BY kind ORDER BY max(utc) DESC")?;
    let stats=q.query_map([from],|r|Ok(json!({"source":r.get::<_,String>(0)?,"first":r.get::<_,i64>(1)?,"last":r.get::<_,i64>(2)?,"batches":r.get::<_,i64>(3)?,"lost":r.get::<_,i64>(4)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({"stats":stats,"utc":now(),"continuous_coverage_guaranteed":false}))
}
pub fn access(c: &Connection, digest: &str, write: bool) -> Result<i64> {
    let Ok((until, days, can)) = c.query_row(
        "SELECT until,days,can_plan FROM access WHERE hash=?",
        [digest],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, bool>(2)?,
            ))
        },
    ) else {
        bail!("未配对或已撤销")
    };
    ensure!(now() < until && (!write || can), "授权已过期或只读");
    Ok(days.min(get(c, "retention")?).min(get(c, "agent_limit")?))
}
pub fn pair(c: &mut Connection, days: i64, write: bool) -> Result<String> {
    ensure!((1..=180).contains(&days), "范围无效");
    let secret = crate::token()?;
    let tr = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    revoke_all(&tr)?;
    tr.execute(
        "INSERT INTO access VALUES(?,?,?,?)",
        params![hash(&secret), now() + 30 * DAY, days, write],
    )?;
    tr.execute(
        "INSERT INTO audit(utc,actor,action,after) VALUES(?,'local','pair',?)",
        params![now(), days],
    )?;
    tr.commit()?;
    Ok(secret)
}
fn revoke_all(c: &Connection) -> Result<()> {
    c.execute(
        "UPDATE plan SET status='revoked' WHERE status='pending'",
        [],
    )?;
    c.execute("DELETE FROM access", [])?;
    c.execute(
        "INSERT INTO audit(utc,actor,action) VALUES(?,'local','revoke')",
        [now()],
    )?;
    Ok(())
}
pub fn revoke(c: &mut Connection) -> Result<()> {
    let tr = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    revoke_all(&tr)?;
    tr.commit()?;
    Ok(())
}
pub fn propose(c: &mut Connection, client: &str, change: Change) -> Result<Value> {
    change.validate()?;
    let tr = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    access(&tr, client, true)?;
    let t = now();
    let n: i64 = tr.query_row("SELECT count(*) FROM plan WHERE until>?", [t - 3600], |r| {
        r.get(0)
    })?;
    ensure!(n < 30, "提议过于频繁");
    let before = get(&tr, &change.key)?;
    ensure!(
        change.key != "agent_limit" || change.value < before,
        "Agent 仅能建议收紧访问范围"
    );
    tr.execute(
        "INSERT INTO plan(client,until,rev,key,val,status) VALUES(?,?,?,?,?,'pending')",
        params![
            client,
            t + 300,
            get(&tr, "revision")?,
            change.key,
            change.value
        ],
    )?;
    let id = tr.last_insert_rowid();
    tr.commit()?;
    Ok(
        json!({"plan":id,"before":before,"after":change.value,"expires":t+300,"status":"pending_local_approval"}),
    )
}
fn change_inner(c: &Connection, actor: &str, ch: &Change, revision: i64) -> Result<()> {
    ch.validate()?;
    ensure!(get(c, "revision")? == revision, "设置已变化，请重新检查");
    let old = get(c, &ch.key)?;
    c.execute(
        "UPDATE config SET value=? WHERE key=?",
        params![ch.value, ch.key],
    )?;
    c.execute("UPDATE config SET value=value+1 WHERE key='revision'", [])?;
    c.execute(
        "INSERT INTO audit(utc,actor,action,before,after,rev) VALUES(?,?,?,?,?,?)",
        params![now(), actor, ch.key, old, ch.value, revision + 1],
    )?;
    if ch.key == "retention" {
        cleanup(c, now())?;
    }
    c.execute("UPDATE plan SET status='stale' WHERE status='pending'", [])?;
    Ok(())
}
pub fn change(c: &mut Connection, ch: Change, revision: i64) -> Result<()> {
    let tr = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    change_inner(&tr, "local", &ch, revision)?;
    tr.commit()?;
    Ok(())
}
pub fn decide(c: &mut Connection, id: i64, allow: bool) -> Result<()> {
    let tr = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (client, rev, ch) = tr.query_row(
        "SELECT client,rev,key,val FROM plan WHERE id=? AND status='pending' AND until>?",
        params![id, now()],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                Change {
                    key: r.get(2)?,
                    value: r.get(3)?,
                },
            ))
        },
    )?;
    access(&tr, &client, true)?;
    tr.execute(
        "UPDATE plan SET status=? WHERE id=?",
        params![if allow { "applied" } else { "rejected" }, id],
    )?;
    if allow {
        change_inner(&tr, "agent+local", &ch, rev)?
    } else {
        tr.execute(
            "INSERT INTO audit(utc,actor,action) VALUES(?,'local','reject')",
            [now()],
        )?;
    }
    tr.commit()?;
    Ok(())
}
pub fn audit(c: &Connection) -> Result<Value> {
    let mut q = c.prepare(
        "SELECT utc,actor,action,before,after,rev FROM audit ORDER BY id DESC LIMIT 100",
    )?;
    let rows=q.query_map([],|r|Ok(json!({"utc":r.get::<_,i64>(0)?,"actor":r.get::<_,String>(1)?,"key":r.get::<_,String>(2)?,"before":r.get::<_,Option<i64>>(3)?,"after":r.get::<_,Option<i64>>(4)?,"revision":r.get::<_,Option<i64>>(5)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!(rows))
}
pub fn pending(c: &Connection) -> Result<Value> {
    let mut q = c.prepare(
        "SELECT id,key,val,until FROM plan WHERE status='pending' AND until>? ORDER BY id DESC",
    )?;
    let rows=q.query_map([now()],|r|Ok(json!({"id":r.get::<_,i64>(0)?,"key":r.get::<_,String>(1)?,"value":r.get::<_,i64>(2)?,"until":r.get::<_,i64>(3)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let a=c.query_row("SELECT until,days,can_plan FROM access WHERE until>?",[now()],|r|Ok(json!({"until":r.get::<_,i64>(0)?,"days":r.get::<_,i64>(1)?,"plan":r.get::<_,bool>(2)?}))).unwrap_or(Value::Null);
    Ok(json!({"grant":a,"pending":rows}))
}
