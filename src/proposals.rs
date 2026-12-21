//! Agents may name existing aliases only. Resolve them again at local approval.
use crate::{
    controls::Action,
    db::{self, access, get, now},
    hash,
};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, TransactionBehavior, params};
use serde_json::{Value, json};

#[derive(serde::Deserialize, rmcp::schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// block, unblock, disable_start, enable_start, disable_updates, restore_updates,
    /// restrict_update_service, restore_update_service, exclude_drivers, restore_drivers,
    /// enable_daily_pause, stop_daily_pause, restore_daily_pause, enable_login or disable_login.
    pub kind: String,
    /// Decimal usage app id for a firewall proposal, startup id for a startup proposal. Omit for updates.
    pub target: Option<String>,
}
impl Request {
    fn resolve(&self, c: &Connection, days: i64) -> Result<Action> {
        let id = self.target.as_deref().unwrap_or_default();
        Ok(match self.kind.as_str() {
            "block" | "unblock" => {
                let app: i64 = id.parse()?;
                ensure!(app > 0);
                let from = (now() / db::DAY - days + 1) * db::DAY;
                let p:String=c.query_row("SELECT path FROM app WHERE id=? AND EXISTS(SELECT 1 FROM activity WHERE activity.app=app.id AND bucket>=?)",params![app,from],|r|r.get(0))?;
                if self.kind == "block" {
                    Action::Block(p)
                } else {
                    Action::Unblock(p)
                }
            }
            "enable_start" | "disable_start" => {
                ensure!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
                if self.kind == "enable_start" {
                    Action::EnableStart(id.into())
                } else {
                    Action::DisableStart(id.into())
                }
            }
            "disable_updates" if id.is_empty() => Action::DisableUpdates,
            "restore_updates" if id.is_empty() => Action::RestoreUpdates,
            "enable_daily_pause" if id.is_empty() => Action::EnableDailyPause,
            "stop_daily_pause" if id.is_empty() => Action::StopDailyPause,
            "restore_daily_pause" if id.is_empty() => Action::RestoreDailyPause,
            "enable_login" if id.is_empty() => Action::EnableLogin,
            "disable_login" if id.is_empty() => Action::DisableLogin,
            "restrict_update_service" if id.is_empty() => Action::RestrictUpdateService,
            "restore_update_service" if id.is_empty() => Action::RestoreUpdateService,
            "exclude_drivers" if id.is_empty() => Action::ExcludeDrivers,
            "restore_drivers" if id.is_empty() => Action::RestoreDrivers,
            _ => bail!("不支持的操作"),
        })
    }
}
pub fn propose(c: &mut Connection, client: &str, q: Request) -> Result<Value> {
    let days = access(c, client, true)?;
    let a = q.resolve(c, days)?;
    let _ = a.review()?;
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure!(
        q.resolve(&tx, access(&tx, client, true)?)? == a,
        "目标已变化"
    );
    let t = now();
    let n: i64 = tx.query_row("SELECT count(*) FROM plan WHERE until>?", [t - 3600], |r| {
        r.get(0)
    })?;
    ensure!(n < 30, "提议过于频繁");
    let key = format!("system.{}", a.key());
    tx.execute(
        "INSERT INTO plan(client,until,rev,key,val,status) VALUES(?,?,?,?,0,'pending')",
        params![client, t + 300, get(&tx, "revision")?, key],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "INSERT INTO system_target(id,target) VALUES(?,?)",
        params![id, q.target],
    )?;
    tx.commit()?;
    Ok(json!({"plan":id,"expires":t+300,"status":"pending_local_approval"}))
}
fn resolve(c: &Connection, id: i64) -> Result<Action> {
    let (client,rev,k,target)=c.query_row("SELECT client,rev,key,target FROM plan JOIN system_target USING(id) WHERE id=? AND until>? AND status='pending'",params![id,now()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<String>>(3)?)))?;
    ensure!(get(c, "revision")? == rev, "提案已过期");
    let q = Request {
        kind: k.strip_prefix("system.").context("无效操作")?.into(),
        target,
    };
    q.resolve(c, access(c, &client, true)?)
}
fn request(c: &Connection, v: &Value) -> Result<(Action, Option<i64>)> {
    if let Some(id) = v["id"].as_i64() {
        return Ok((resolve(c, id)?, Some(id)));
    }
    Ok((serde_json::from_value(v["action"].clone())?, None))
}
fn details(a: &Action) -> Result<Value> {
    let (text, admin) = a.review()?;
    Ok(
        json!({"text":text,"machine":admin,"key":a.key(),"token":hash(&format!("{}:{text}",serde_json::to_string(a)?))}),
    )
}
pub fn preview(c: &Connection, v: &Value) -> Result<Value> {
    details(&request(c, v)?.0)
}
pub fn execute(c: &mut Connection, v: &Value) -> Result<Value> {
    let (action, id) = request(c, v)?;
    ensure!(
        details(&action)?["token"] == v["token"],
        "目标已改变，请重新确认"
    );
    if let Some(n) = id {
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(action == resolve(&tx, n)?, "目标已变化");
        ensure!(
            tx.execute(
                "UPDATE plan SET status='confirmed' WHERE id=? AND status='pending'",
                [n]
            )? == 1
        );
        tx.commit()?;
    }
    let result = action.execute();
    let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if let Some(n) = id {
        tx.execute(
            "UPDATE plan SET status=? WHERE id=?",
            params![if result.is_ok() { "applied" } else { "failed" }, n],
        )?;
    }
    let key = format!(
        "system.{}{}",
        action.key(),
        if result.is_ok() { "" } else { ".failed" }
    );
    tx.execute(
        "INSERT INTO audit(utc,actor,action) VALUES(?,?,?)",
        params![
            now(),
            if id.is_some() { "agent+local" } else { "local" },
            key
        ],
    )?;
    tx.commit()?;
    result?;
    Ok(json!(true))
}
