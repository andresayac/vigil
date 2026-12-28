//! The dispatcher: runs an action, journals it, and undoes it later from the journal.

use std::panic::{AssertUnwindSafe, catch_unwind};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::datadir::is_admin;
use crate::error::{ActionError, Result};
use crate::params::Params;
use crate::quarantine::{new_id, now_iso};
use crate::store::{Record, Store};
use vigil_i18n::tr;

/// An action the app can offer for a finding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ActionSpec {
    /// Operation id, e.g. `service.disable`.
    pub op: String,
    /// Button / menu text.
    pub label: String,
    /// What it acts on, shown in the confirmation.
    pub target: String,
    /// One sentence: what will happen.
    pub explain: String,
    pub params: Value,
    /// contain | disable | remove | fix | inspect
    pub group: String,
    /// Deletes or kills something.
    pub destructive: bool,
    /// Can be undone from History.
    pub reversible: bool,
    /// Needs an elevated app.
    pub admin: bool,
    /// Extra caution shown in the confirmation.
    pub warning: String,
    /// The steps of a composite action.
    pub steps: Vec<ActionSpec>,
}

impl Default for ActionSpec {
    fn default() -> Self {
        ActionSpec {
            op: String::new(),
            label: String::new(),
            target: String::new(),
            explain: String::new(),
            params: Value::Object(Map::new()),
            group: "inspect".to_string(),
            destructive: false,
            reversible: true,
            admin: true,
            warning: String::new(),
            steps: Vec::new(),
        }
    }
}

impl ActionSpec {
    pub fn new(op: &str, label: &str, target: &str, explain: &str, params: Value) -> Self {
        ActionSpec {
            op: op.to_string(),
            label: label.to_string(),
            target: target.to_string(),
            explain: explain.to_string(),
            params,
            ..ActionSpec::default()
        }
    }
}

/// What an operation did, and the data its undo handler needs (`None` = it cannot be undone).
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub message: String,
    pub undo: Option<Value>,
}

impl Outcome {
    pub fn new(message: impl Into<String>, undo: Option<Value>) -> Self {
        Outcome {
            message: message.into(),
            undo,
        }
    }

    pub fn done(message: impl Into<String>) -> Self {
        Outcome {
            message: message.into(),
            undo: None,
        }
    }
}

/// Runs an operation: (parameters, store, id of the journal record being written).
pub(crate) type RunOp = fn(Params<'_>, &Store, &str) -> Result<Outcome>;
/// Undoes an operation from its undo data; returns the message for the journal.
pub(crate) type UndoOp = fn(Params<'_>, &Store) -> Result<String>;

/// Everything the engine knows about an operation. Each module lists its own in an `OPS` table: the
/// handlers, the name History shows and what the rest of Vigil derives from it come from here only.
pub struct OpDef {
    /// The id journal records and requests use. Never changes: History undoes old records by it.
    pub id: &'static str,
    /// The name History shows (an English template of the catalogs).
    pub label: &'static str,
    run: RunOp,
    undo: Option<UndoOp>,
    /// A standard user may run it.
    pub no_admin: bool,
    /// What it acts on disappears from the system: the watch forgets the item at once, so one that
    /// comes back is reported.
    pub removes: bool,
}

impl OpDef {
    pub(crate) const fn new(id: &'static str, label: &'static str, run: RunOp) -> Self {
        Self {
            id,
            label,
            run,
            undo: None,
            no_admin: false,
            removes: false,
        }
    }

    pub(crate) const fn undo(mut self, undo: UndoOp) -> Self {
        self.undo = Some(undo);
        self
    }

    pub(crate) const fn no_admin(mut self) -> Self {
        self.no_admin = true;
        self
    }

    pub(crate) const fn removes(mut self) -> Self {
        self.removes = true;
        self
    }

    /// History can undo it.
    pub const fn reversible(&self) -> bool {
        self.undo.is_some()
    }
}

/// Every operation of the engine.
pub fn ops() -> impl Iterator<Item = &'static OpDef> {
    [
        crate::ops::OPS,
        crate::tuning::OPS,
        crate::firewall::OPS,
        crate::defender::OPS,
        crate::programs::OPS,
        crate::accounts::OPS,
        crate::browser::OPS,
        crate::posture::OPS,
        crate::quarantine::OPS,
        crate::storage::OPS,
        crate::autostart::OPS,
    ]
    .into_iter()
    .flatten()
}

/// The definition of an operation, by id.
pub fn op(id: &str) -> Option<&'static OpDef> {
    crate::testing::op(id).or_else(|| ops().find(|op| op.id == id))
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        tr!("internal error")
    }
}

/// Runs one action and journals it. Never fails or panics: the record says whether it worked.
pub fn execute(spec: &ActionSpec, store: &Store, batch: Option<&str>, item: &str) -> Record {
    let id = new_id();
    let params = if spec.params.is_null() {
        Value::Object(Map::new())
    } else {
        spec.params.clone()
    };
    let mut map = Map::new();
    map.insert("id".into(), json!(id));
    map.insert("batch".into(), batch.map_or(Value::Null, |b| json!(b)));
    map.insert("time".into(), json!(now_iso()));
    map.insert("op".into(), json!(spec.op));
    map.insert("label".into(), json!(spec.label));
    map.insert("target".into(), json!(spec.target));
    map.insert("item".into(), json!(item));
    map.insert("params".into(), params.clone());
    map.insert("ok".into(), json!(false));
    map.insert("message".into(), json!(""));
    map.insert("undo".into(), Value::Null);
    map.insert("undone".into(), json!(false));
    let handler = op(&spec.op);
    let result: Result<Outcome> = match handler {
        None => Err(ActionError::new(tr!("unknown action {0}", spec.op))),
        Some(op) if spec.admin && !op.no_admin && !is_admin() => {
            Err(ActionError::new(tr!("this action needs Vigil to run as administrator")))
        }
        Some(op) => match catch_unwind(AssertUnwindSafe(|| (op.run)(Params::new(&params), store, &id))) {
            Ok(result) => result,
            Err(payload) => Err(ActionError::new(tr!(
                "unexpected error: {0}",
                panic_text(payload.as_ref())
            ))),
        },
    };
    match result {
        Ok(outcome) => {
            map.insert("ok".into(), json!(true));
            map.insert("message".into(), json!(outcome.message));
            let has_undo = handler.is_some_and(OpDef::reversible);
            map.insert(
                "undo".into(),
                if has_undo {
                    outcome.undo.unwrap_or(Value::Null)
                } else {
                    Value::Null
                },
            );
        }
        Err(error) => {
            map.insert("message".into(), json!(error.message()));
        }
    }
    let record = Record(map);
    if let Err(error) = store.append(&record) {
        let mut map = record.0.clone();
        let message = tr!("{0} (not saved in the journal: {1})", record.message(), error);
        map.insert("message".into(), json!(message));
        return Record(map);
    }
    record
}

/// Runs a single action, or every step of a composite one (sharing a batch id).
pub fn execute_plan(spec: &ActionSpec, store: &Store, item: &str, progress: &dyn Fn(&str)) -> Vec<Record> {
    let single = [spec.clone()];
    let steps: &[ActionSpec] = if spec.steps.is_empty() { &single } else { &spec.steps };
    let batch = if spec.steps.is_empty() { None } else { Some(new_id()) };
    steps
        .iter()
        .map(|step| {
            progress(&step.label);
            execute(step, store, batch.as_deref(), item)
        })
        .collect()
}

/// True when History can offer to undo this record.
pub fn can_undo(record: &Record) -> bool {
    record.ok() && record.undo_data().is_some() && !record.undone() && op(record.op()).is_some_and(OpDef::reversible)
}

/// Undoes one journaled action and marks it undone.
pub fn undo(record_id: &str, store: &Store) -> Result<Record> {
    let Some(mut record) = store.find(record_id) else {
        return Err(ActionError::new(tr!("that action is not in the journal")));
    };
    if !can_undo(&record) {
        return Err(ActionError::new(tr!("that action cannot be undone")));
    }
    let op = op(record.op()).ok_or_else(|| ActionError::new(tr!("that action cannot be undone")))?;
    if !is_admin() && !op.no_admin {
        return Err(ActionError::new(tr!("undoing needs Vigil to run as administrator")));
    }
    let Some(undo_fn) = op.undo else {
        return Err(ActionError::new(tr!("that action cannot be undone")));
    };
    let data = record.undo_data().cloned().unwrap_or(Value::Null);
    let message = match catch_unwind(AssertUnwindSafe(|| undo_fn(Params::new(&data), store))) {
        Ok(result) => result?,
        Err(payload) => {
            return Err(ActionError::new(tr!(
                "unexpected error: {0}",
                panic_text(payload.as_ref())
            )));
        }
    };
    record.0.insert("undone".into(), json!(true));
    record.0.insert("undone_at".into(), json!(now_iso()));
    record.0.insert("undo_message".into(), json!(message));
    store.update(&record)?;
    Ok(record)
}

/// Undoes every step of a composite action, last step first. Each result carries the error, if any.
pub fn undo_batch(batch: &str, store: &Store) -> Vec<(Record, Option<String>)> {
    let records: Vec<Record> = store
        .records()
        .into_iter()
        .filter(|r| r.batch() == Some(batch))
        .collect();
    let mut results = Vec::new();
    for record in records.into_iter().rev() {
        if !can_undo(&record) {
            continue;
        }
        match undo(record.id(), store) {
            Ok(done) => results.push((done, None)),
            Err(error) => results.push((record, Some(error.message().to_string()))),
        }
    }
    results
}
