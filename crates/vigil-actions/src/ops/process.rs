//! Ending and pausing processes.

use crate::engine::Outcome;
use crate::error::{Result, fail};
use crate::params::{Params, as_int, text_of, truthy};
use crate::procs::{self, Proc};
use crate::store::Store;
use serde_json::{Value, json};
use vigil_i18n::tr;

pub(super) fn op_process_terminate(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    let path = p.str_or_empty("path");
    let pids: Vec<i64> = p.list("pids").into_iter().filter_map(as_int).collect();
    let names: Vec<String> = p.list("names").into_iter().filter(|v| truthy(v)).map(text_of).collect();
    let scan_started = p.str_or_empty("scan_started");
    let found = procs::find_processes(
        Some(path.as_str()).filter(|s| !s.is_empty()),
        &pids,
        &names,
        Some(scan_started.as_str()).filter(|s| !s.is_empty()),
    );
    // A group ended from the process list names each instance (PID + start time): a PID reused since
    // the confirmation is left alone.
    let instances: Vec<(i64, f64)> = p
        .list("instances")
        .into_iter()
        .filter_map(|v| Some((as_int(v.get("pid")?)?, v.get("create_time")?.as_f64()?)))
        .collect();
    let found: Vec<Proc> = if instances.is_empty() {
        found
    } else {
        found
            .into_iter()
            .filter(|proc| {
                instances.iter().any(|(pid, started)| {
                    *pid == i64::from(proc.pid)
                        && procs::create_time(proc.pid).is_some_and(|now| (now - started).abs() <= 1.0)
                })
            })
            .collect()
    };
    if found.is_empty() {
        return Ok(Outcome::done(tr!("no matching process is running now")));
    }
    let (done, failed) = procs::terminate(&found, p.flag("tree"));
    if !failed.is_empty() && done.is_empty() {
        return fail(failed.join("; "));
    }
    let mut message = if done.is_empty() {
        tr!("nothing was ended")
    } else {
        tr!("ended {0}", done.join(", "))
    };
    if !failed.is_empty() {
        message.push_str(&tr!(". Not ended: {0}", failed.join("; ")));
    }
    Ok(Outcome::done(message))
}

/// The process of `params["pid"]` if it is still the same instance (`create_time`) and may be touched.
pub(crate) fn live_process(p: Params<'_>, protect: bool) -> Result<Proc> {
    let proc = Proc::get(p.req_int("pid")?)?;
    if p.flag("create_time") {
        let recorded = p.float("create_time").unwrap_or(0.0);
        let Some(started) = proc.create_time() else {
            return fail(tr!("access denied"));
        };
        if (started - recorded).abs() > 1.0 {
            return fail(tr!("that process has exited (its PID now belongs to another program)"));
        }
    }
    if protect && let Some(reason) = procs::process_protection(&proc) {
        return fail(tr!("not allowed: {0}", reason));
    }
    Ok(proc)
}

fn process_suspend(p: Params<'_>, resume: bool) -> Result<Outcome> {
    let proc = live_process(p, true)?;
    procs::suspend(proc.pid, resume)?;
    let label = proc.describe();
    if resume {
        return Ok(Outcome::done(tr!("resumed {0}", label)));
    }
    let created = proc.create_time().map_or(Value::Null, |t| json!(t));
    Ok(Outcome::new(
        tr!("suspended {0}", label),
        Some(json!({ "pid": proc.pid, "create_time": created })),
    ))
}

pub(super) fn op_process_suspend(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    process_suspend(p, false)
}

pub(super) fn op_process_resume(p: Params<'_>, _store: &Store, _id: &str) -> Result<Outcome> {
    process_suspend(p, true)
}

pub(super) fn undo_process_suspend(u: Params<'_>, _store: &Store) -> Result<String> {
    Ok(process_suspend(u, true)?.message)
}
