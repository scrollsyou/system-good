//! Optional calendar renewal for an existing Windows pause. PolicyState is read-only.
use crate::{
    pause_task as task,
    policy::{open, read},
};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Days, Local, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use winreg::{RegKey, enums::*, transaction::Transaction};
const UX: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
const STATUS: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings";
const EFFECTIVE: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\PolicyState";
const SAVED: &str = r"SOFTWARE\SystemGood\DailyPause";
const MARK: &str = "ScheduleV1";
const NAMES: [&str; 3] = [
    "PauseFeatureUpdatesEndTime",
    "PauseQualityUpdatesEndTime",
    "PauseUpdatesExpiryTime",
];
const RW: u32 = KEY_QUERY_VALUE | KEY_SET_VALUE;
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Schedule {
    pub id: String,
    pub digest: String,
    pub active: bool,
    original: String,
    expected: String,
    day: NaiveDate,
    checked: i64,
    outcome: String,
}
fn parse(s: &str) -> Result<DateTime<Local>> {
    Ok(DateTime::parse_from_rfc3339(s)?.with_timezone(&Local))
}
fn read_end(key: &RegKey) -> Result<String> {
    let s = key.get_value::<String, _>(NAMES[0])?;
    for n in &NAMES[1..] {
        ensure!(key.get_value::<String, _>(n)? == s, "暂停日期不一致");
    }
    parse(&s)?;
    Ok(s)
}
fn configured(root: &RegKey, path: &str, keys: &[&str]) -> Result<bool> {
    let Some(reg) = open(root, path)? else {
        return Ok(false);
    };
    for n in keys {
        match reg.get_raw_value(n) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}
fn managed(root: &RegKey) -> Result<bool> {
    let au = open(
        root,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
    )?;
    if let Some(au) = au
        && (read(&au, "UseWUServer")?.unwrap_or(0) != 0 || read(&au, "AUOptions")?.is_some())
    {
        return Ok(true);
    }
    let names = [
        "PauseQualityUpdatesStartTime",
        "PauseFeatureUpdatesStartTime",
        "PauseQualityUpdates",
        "PauseFeatureUpdates",
        "SetDisablePauseUXAccess",
        "WUServer",
    ];
    Ok(configured(
        root,
        r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
        &names,
    )? || configured(
        root,
        r"SOFTWARE\Microsoft\PolicyManager\current\device\Update",
        &names,
    )?)
}
fn eligible(root: &RegKey, now: DateTime<Local>) -> Result<String> {
    ensure!(!managed(root)?, "已有管理策略");
    let k = root.open_subkey(STATUS)?;
    ensure!(
        read(&k, "PausedQualityStatus")? == Some(1) && read(&k, "PausedFeatureStatus")? == Some(1),
        "请先在 Windows 设置中暂停更新"
    );
    let end = read_end(&root.open_subkey(UX)?)?;
    ensure!(parse(&end)? > now, "暂停已过期");
    let p = root.open_subkey(EFFECTIVE)?;
    for (i, flag) in ["FeatureUpdatesPaused", "QualityUpdatesPaused"]
        .iter()
        .enumerate()
    {
        ensure!(
            read(&p, flag)? == Some(1) && parse(&p.get_value::<String, _>(NAMES[i])?)? > now,
            "内部暂停信息缺失或已到期"
        );
    }
    Ok(end)
}
fn load(key: &RegKey) -> Result<Option<Schedule>> {
    match key.get_value::<String, _>(MARK) {
        Ok(s) => {
            let record: Schedule = serde_json::from_str(&s)?;
            ensure!(
                record.id.len() == 32 && record.id.bytes().all(|b| b.is_ascii_hexdigit()),
                "无效计划编号"
            );
            Ok(Some(record))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn saved(root: &RegKey) -> Result<Option<Schedule>> {
    Ok(open(root, SAVED)?.map(|k| load(&k)).transpose()?.flatten())
}
fn put(key: &RegKey, s: &Schedule) -> Result<()> {
    key.set_value(MARK, &serde_json::to_string(s)?)?;
    ensure!(load(key)?.as_ref() == Some(s), "计划回读失败");
    Ok(())
}
fn stage(
    state: &RegKey,
    ux: impl FnOnce() -> Result<RegKey>,
    old: &Schedule,
    new: &Schedule,
) -> Result<()> {
    ensure!(load(state)?.as_ref() == Some(old), "任务配置已改变");
    if old.expected != new.expected {
        let ux = ux()?;
        ensure!(read_end(&ux)? == old.expected, "暂停日期已被其他操作修改");
        for n in NAMES {
            ux.set_value(n, &new.expected)?
        }
        ensure!(read_end(&ux)? == new.expected, "暂停请求回读失败");
    }
    put(state, new)
}
// Only persistent registry hives support KTM. Never fall back to sequential writes on HKLM.
fn transaction(root: &RegKey, old: &Schedule, new: &Schedule) -> Result<()> {
    let tx = Transaction::new()?;
    let state = root.open_subkey_transacted_with_flags(SAVED, &tx, RW)?;
    stage(
        &state,
        || Ok(root.open_subkey_transacted_with_flags(UX, &tx, RW)?),
        old,
        new,
    )?;
    drop(state);
    tx.commit()?;
    Ok(())
}
fn commit(root: &RegKey, old: &Schedule, new: &Schedule) -> Result<()> {
    // A stop must remain possible even if this Windows installation cannot
    // transact on UX. A metadata-only transition touches a single value.
    if old.expected == new.expected {
        let state = root.open_subkey_with_flags(SAVED, RW)?;
        ensure!(load(&state)?.as_ref() == Some(old), "任务配置已改变");
        return put(&state, new);
    }
    #[cfg(not(test))]
    transaction(root, old, new)?;
    #[cfg(test)]
    {
        // Private RegLoadAppKey hives on this Windows build reject KTM with 6801.
        assert_ne!(root.raw_handle(), HKEY_LOCAL_MACHINE);
        stage(
            &root.open_subkey_with_flags(SAVED, RW)?,
            || Ok(root.open_subkey_with_flags(UX, RW)?),
            old,
            new,
        )?;
    }
    ensure!(saved(root)?.as_ref() == Some(new), "计划提交后状态发生变化");
    if old.expected != new.expected {
        ensure!(
            read_end(&root.open_subkey(UX)?)? == new.expected,
            "日历提交后已变化"
        );
    }
    Ok(())
}
fn advance(end: &str, last: NaiveDate, now: DateTime<Local>) -> Result<Option<String>> {
    let previous = parse(end)?;
    ensure!(previous > now, "暂停已过期");
    let elapsed = (now.date_naive() - last).num_days();
    ensure!(elapsed >= 0, "日期回拨");
    if elapsed == 0 {
        return Ok(None);
    }
    let elapsed = elapsed.min(35) as u64;
    let cap = now.checked_add_days(Days::new(35)).context("无效日历")?;
    let next = previous
        .checked_add_days(Days::new(elapsed))
        .context("无效到期日")?
        .min(cap);
    if next.date_naive() <= previous.date_naive() {
        return Ok(None);
    }
    Ok(Some(
        next.with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Secs, true),
    ))
}
fn check(root: &RegKey, old: &Schedule, now: DateTime<Local>) -> Result<()> {
    ensure!(old.active, "任务已停用");
    let mut new = old.clone();
    new.checked = now.timestamp();
    let plan = (|| -> Result<Option<String>> {
        ensure!(eligible(root, now)? == old.expected, "暂停配置已被手动更改");
        advance(&old.expected, old.day, now)
    })();
    match plan {
        Err(_) => {
            new.active = false;
            new.outcome = "review".into();
            commit(root, old, &new)?;
            bail!("外部变更、暂停失效或无法核实，顺延已停止")
        }
        Ok(None) if old.day == now.date_naive() => return Ok(()),
        Ok(None) => new.outcome = "at_limit".into(),
        Ok(Some(request)) => {
            new.expected = request;
            new.outcome = "requested".into()
        }
    }
    new.day = now.date_naive();
    commit(root, old, &new)
}
fn local() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}
pub fn run_scheduled() -> Result<()> {
    let root = local();
    let s = saved(&root)?.context("未登记任务")?;
    ensure!(s.active && task::is_worker(&s)?, "执行文件或任务状态不符");
    if let Err(error) = check(&root, &s, Local::now()) {
        // A failed atomic transaction leaves the prior day and dates unchanged.
        if saved(&root)?.as_ref() == Some(&s) {
            let mut blocked = s.clone();
            blocked.active = false;
            blocked.outcome = "write_failed".into();
            blocked.checked = crate::db::now();
            put(&root.open_subkey_with_flags(SAVED, RW)?, &blocked)?;
        }
        return Err(error);
    }
    Ok(())
}

fn matches_policy(root: &RegKey, requested: Option<i64>) -> (Option<i64>, Option<i64>, bool) {
    let p = open(root, EFFECTIVE).ok().flatten();
    let date = |i: usize| -> Option<i64> {
        parse(&p.as_ref()?.get_value::<String, _>(NAMES[i]).ok()?)
            .ok()
            .map(|d| d.timestamp())
    };
    let f = date(0);
    let q = date(1);
    let flags = p.as_ref().is_some_and(|k| {
        ["FeatureUpdatesPaused", "QualityUpdatesPaused"]
            .iter()
            .all(|n| read(k, n).ok().flatten() == Some(1))
    });
    (
        f,
        q,
        flags && requested.is_some() && requested == f && requested == q,
    )
}
pub(crate) fn annotate(v: &mut Value, inspect_task: bool) {
    let root = local();
    let (f, q, aligned) = matches_policy(&root, v["expiration"].as_i64());
    v["policy_feature"] = json!(f);
    v["policy_quality"] = json!(q);
    v["dates_aligned"] = json!(aligned && v["state"] == "paused");
    v["renewal"] = match saved(&root) {
        Ok(None) => json!({"state":"off","eligible":eligible(&root,Local::now()).is_ok()}),
        Err(_) => json!({"state":"unknown"}),
        Ok(Some(s)) => {
            let current = eligible(&root, Local::now()).is_ok_and(|end| end == s.expected);
            let task_state = if inspect_task {
                task::inspect(&s).unwrap_or("unknown")
            } else {
                "unchecked"
            };
            let now = Local::now();
            let missed = (now.date_naive() - s.day).num_days();
            let overdue = missed > 1
                || (missed == 1
                    && now.time() >= chrono::NaiveTime::from_hms_opt(8, 15, 0).unwrap());
            let state = if !s.active || !current {
                "review"
            } else if inspect_task && task_state != "ready" {
                "task_error"
            } else if overdue {
                "overdue"
            } else if v["dates_aligned"] == true {
                "aligned"
            } else {
                "pending"
            };
            json!({"state":state,"task":task_state,"checked":s.checked,"outcome":s.outcome,"original":parse(&s.original).ok().map(|t|t.timestamp()),"can_restore":current&&s.original!=s.expected&&parse(&s.original).is_ok_and(|d|d>Local::now())})
        }
    };
}
pub(crate) fn review(enable: bool, restore: bool) -> Result<String> {
    let root = local();
    let current = saved(&root)?;
    if enable {
        ensure!(current.is_none(), "已有顺延任务，请先停用");
        let date = parse(&eligible(&root, Local::now())?)?;
        return Ok(format!(
            "现有暂停至 {}。安装一份受保护的程序副本到 Program Files，创建可见的 Windows 计划任务。使用授权管理员账户，在该账户登录和每天 08:00 检查一次。明天起每天请求顺延一天，漏跑可补，不超过当日后 35 天。\n\n实验功能，仅修改暂停日历。Windows 可能忽略请求，仍可能检查和安装更新。长期暂停会推迟安全修复，请定期验证。手动恢复或改期会停止顺延。",
            date.format("%Y-%m-%d %H:%M")
        ));
    }
    let s = current.context("未找到已登记的计划")?;
    let details = if restore {
        ensure!(
            eligible(&root, Local::now())? == s.expected
                && s.original != s.expected
                && parse(&s.original)? > Local::now(),
            "原日期已失效或日历有变化"
        );
        format!(
            "同时将暂停日历恢复到 {}。",
            parse(&s.original)?.format("%Y-%m-%d %H:%M")
        )
    } else {
        "保留当前暂停日期，不自动恢复 Windows 更新。".to_owned()
    };
    Ok(format!(
        "停止每日顺延，移除本工具登记的计划任务和执行副本。{details}"
    ))
}
pub(crate) fn apply(enable: bool, restore: bool) -> Result<()> {
    review(enable, restore)?;
    let root = local();
    if enable {
        let now = Local::now();
        let end = eligible(&root, now)?;
        let key = root.create_subkey_with_flags(SAVED, RW)?.0;
        let mut s = Schedule {
            id: crate::token()?[..32].into(),
            digest: task::source_digest()?,
            original: end.clone(),
            expected: end,
            day: now.date_naive(),
            checked: now.timestamp(),
            active: false,
            outcome: "installing".into(),
        };
        ensure!(load(&key)?.is_none(), "已有顺延配置");
        put(&key, &s)?;
        let installed = (|| -> Result<()> {
            task::install(&s)?;
            ensure!(
                task::inspect(&s)? == "ready" && eligible(&root, Local::now())? == s.expected,
                "安装后核验失败"
            );
            s.active = true;
            s.outcome = "enrolled".into();
            put(&key, &s)
        })();
        if let Err(e) = installed {
            if task::remove(&s).is_ok() {
                key.delete_value(MARK)?;
            }
            return Err(e);
        }
    } else {
        let old = saved(&root)?.context("任务已移除")?;
        let mut stopped = old.clone();
        stopped.active = false;
        stopped.outcome = "stopping".into();
        if restore {
            let now = Local::now();
            ensure!(
                parse(&old.original)? > now && eligible(&root, now)? == old.expected,
                "原日期已失效或暂停发生变化"
            );
            stopped.expected = old.original.clone()
        }
        commit(&root, &old, &stopped)?;
        task::remove(&stopped)?;
        root.open_subkey_with_flags(SAVED, RW)?.delete_value(MARK)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const END: &str = "2027-01-25T02:42:14Z";
    #[test]
    fn private_hive_transaction_fails_closed() -> Result<()> {
        let (root, s) = fixture()?;
        let mut changed = s.clone();
        changed.expected = "2027-01-26T00:00:00Z".into();
        if transaction(&root, &s, &changed).is_err() {
            assert_eq!(saved(&root)?.as_ref(), Some(&s));
            assert_eq!(read_end(&root.open_subkey(UX)?)?, END);
        } else {
            assert_eq!(saved(&root)?.as_ref(), Some(&changed));
            assert_eq!(read_end(&root.open_subkey(UX)?)?, changed.expected);
        }
        Ok(())
    }
    #[test]
    #[ignore = "Only opens the machine's existing pause dates for read inside an aborted transaction"]
    fn validate_local_calendar_read() -> Result<()> {
        let root = local();
        let tx = Transaction::new()?;
        let calendar = root.open_subkey_transacted_with_flags(UX, &tx, KEY_QUERY_VALUE)?;
        let end = read_end(&calendar)?;
        drop(calendar);
        tx.rollback()?;
        ensure!(end == eligible(&root, Local::now())?);
        println!(
            "calendar={end} policy={:?}",
            matches_policy(&root, Some(parse(&end)?.timestamp()))
        );
        Ok(())
    }
    fn at(day: &str) -> DateTime<Local> {
        parse(&format!("{day}T00:00:00Z")).unwrap()
    }
    fn fixture() -> Result<(RegKey, Schedule)> {
        let r = crate::policy::hive();
        let ux = r.create_subkey(UX)?.0;
        for n in NAMES {
            ux.set_value(n, &END)?
        }
        let p = r.create_subkey(EFFECTIVE)?.0;
        for n in &NAMES[..2] {
            p.set_value(n, &END)?
        }
        for n in ["QualityUpdatesPaused", "FeatureUpdatesPaused"] {
            p.set_value(n, &1u32)?
        }
        let st = r.create_subkey(STATUS)?.0;
        for n in ["PausedQualityStatus", "PausedFeatureStatus"] {
            st.set_value(n, &1u32)?
        }
        let s = Schedule {
            id: "a".repeat(32),
            digest: String::new(),
            original: END.into(),
            expected: END.into(),
            day: at("2026-12-21").date_naive(),
            checked: 0,
            active: true,
            outcome: "enrolled".into(),
        };
        put(&r.create_subkey(SAVED)?.0, &s)?;
        Ok((r, s))
    }
    #[test]
    fn one_per_day_missed_days_and_new_year() -> Result<()> {
        let today = at("2026-12-21").date_naive();
        assert_eq!(advance(END, today, at("2026-12-21"))?, None);
        assert_eq!(
            advance(END, today, at("2026-12-22"))?.unwrap(),
            "2027-01-26T00:00:00Z"
        );
        assert_eq!(
            advance(END, today, at("2027-01-01"))?.unwrap(),
            "2027-02-05T00:00:00Z"
        );
        assert_eq!(
            advance("2026-12-30T01:00:00Z", today, at("2026-12-23"))?.unwrap(),
            "2027-01-01T01:00:00Z"
        );
        assert!(advance(END, today, at("2026-12-20")).is_err());
        assert!(advance(END, today, at("2027-01-26")).is_err());
        Ok(())
    }
    #[test]
    fn simulate_one_year_with_logins_and_skipped_days() -> Result<()> {
        let (r, mut record) = fixture()?;
        let start = at("2026-12-21");
        let policy = r.create_subkey(EFFECTIVE)?.0;
        let mut attempts = 0;
        for day in 1..=365 {
            if day % 9 == 0 {
                continue;
            }
            let now = start.checked_add_days(Days::new(day)).unwrap();
            check(&r, &record, now)?;
            record = saved(&r)?.unwrap();
            let requested = parse(&record.expected)?;
            assert_eq!(requested.date_naive(), now.date_naive() + Days::new(35));
            assert!(!matches_policy(&r, Some(requested.timestamp())).2);
            // Simulate an OS that accepts the new dates. Only this private test
            // double writes PolicyState. A real Windows build can ignore UX.
            for n in &NAMES[..2] {
                policy.set_value(n, &record.expected)?
            }
            assert!(matches_policy(&r, Some(requested.timestamp())).2);
            check(&r, &record, now + chrono::Duration::minutes(5))?;
            assert_eq!(saved(&r)?.as_ref(), Some(&record));
            attempts += 1;
        }
        assert_eq!(attempts, 325);
        assert_eq!(record.day, start.date_naive() + Days::new(365));
        Ok(())
    }
    #[test]
    fn no_writes_after_expiry_or_delayed_policy_timeout() -> Result<()> {
        let (root, s) = fixture()?;
        check(&root, &s, at("2027-01-20"))?;
        let last = saved(&root)?.unwrap();
        assert_ne!(last.expected, s.expected);
        // The real policy deadline has passed even though the UX looks paused.
        assert!(check(&root, &last, at("2027-01-26")).is_err());
        assert!(!saved(&root)?.unwrap().active);
        assert_eq!(read_end(&root.open_subkey(UX)?)?, last.expected);
        Ok(())
    }
    #[test]
    fn isolated_calendar_daily_transaction_and_restore() -> Result<()> {
        let (r, old) = fixture()?;
        let now = at("2026-12-22");
        check(&r, &old, now)?;
        let next = saved(&r)?.unwrap();
        assert_eq!(next.expected, "2027-01-26T00:00:00Z");
        assert_eq!(read_end(&r.open_subkey(UX)?)?, next.expected);
        assert!(!matches_policy(&r, Some(parse(&next.expected)?.timestamp())).2);
        check(&r, &next, now)?;
        assert_eq!(saved(&r)?, Some(next.clone()));
        let mut rollback = next.clone();
        rollback.expected = old.original;
        rollback.active = false;
        commit(&r, &next, &rollback)?;
        assert_eq!(read_end(&r.open_subkey(UX)?)?, END);
        assert!(matches_policy(&r, Some(parse(END)?.timestamp())).2);
        Ok(())
    }
    #[test]
    fn respects_user_resume_change_conflict_and_policy() -> Result<()> {
        for case in 0..5 {
            let (root, old) = fixture()?;
            match case {
                0 => root
                    .create_subkey(STATUS)?
                    .0
                    .set_value("PausedQualityStatus", &0u32)?,
                1 => root
                    .create_subkey(UX)?
                    .0
                    .set_value(NAMES[2], &"2027-01-01T00:00:00Z")?,
                2 => root
                    .create_subkey(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU")?
                    .0
                    .set_value("UseWUServer", &1u32)?,
                3 => {
                    for n in NAMES {
                        root.create_subkey(UX)?
                            .0
                            .set_value(n, &"2027-01-21T00:00:00Z")?
                    }
                }
                _ => root
                    .create_subkey(EFFECTIVE)?
                    .0
                    .set_value("FeatureUpdatesPaused", &0u32)?,
            }
            let ux = root.open_subkey(UX)?;
            let before = NAMES.map(|n| ux.get_value::<String, _>(n).unwrap());
            assert!(check(&root, &old, at("2026-12-22")).is_err());
            assert!(!saved(&root)?.unwrap().active);
            assert_eq!(before, NAMES.map(|n| ux.get_value::<String, _>(n).unwrap()));
        }
        Ok(())
    }
    #[test]
    fn stale_write_cannot_overwrite_manual_change() -> Result<()> {
        let (r, s) = fixture()?;
        r.create_subkey(UX)?
            .0
            .set_value(NAMES[2], &"2027-01-01T00:00:00Z")?;
        let mut n = s.clone();
        n.expected = "2027-01-26T00:00:00Z".into();
        assert!(commit(&r, &s, &n).is_err());
        assert_eq!(saved(&r)?.as_ref(), Some(&s));
        Ok(())
    }
}
