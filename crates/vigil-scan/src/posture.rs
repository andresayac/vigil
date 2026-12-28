//! Items that are not executables: programs, extensions, events and security configuration.

use std::collections::BTreeSet;

use chrono::{Local, NaiveDate, NaiveDateTime};
use serde_json::{Map, Value, json};

use crate::lenient::{eq_num, str_of, take};
use crate::model::{Flag, Item};
use vigil_i18n::tr;

mod config;
mod events;
mod firewall;
mod inventory;
#[cfg(test)]
mod tests;

pub(crate) use config::config_items;
pub(crate) use events::event_items;
pub(crate) use inventory::{extension_items, program_items};

fn days_since(iso: &Value) -> Option<i64> {
    let text = iso.as_str().filter(|s| !s.is_empty())?;
    let head = take(text, 19);
    let parsed = NaiveDateTime::parse_from_str(head, "%Y-%m-%dT%H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(head, "%Y-%m-%d %H:%M:%S"))
        .or_else(|_| NaiveDateTime::parse_from_str(head, "%Y-%m-%dT%H:%M"))
        .or_else(|_| NaiveDateTime::parse_from_str(head, "%Y-%m-%d %H:%M"))
        .ok()
        .or_else(|| {
            NaiveDate::parse_from_str(head, "%Y-%m-%d")
                .ok()
                .and_then(|d| d.and_hms_opt(0, 0, 0))
        })?;
    let seconds = (Local::now().naive_local() - parsed).num_seconds();
    Some(seconds.div_euclid(86_400))
}

/// A count with its noun in the right number: "1 time", "3 times".
/// "1 time" / "3 times": both forms are whole templates (`tl!`), so each language places the number.
fn count(number: &Value, one: &'static str, many: &'static str) -> String {
    let n = str_of(number);
    if eq_num(number, 1.0) { tr!(one, n) } else { tr!(many, n) }
}

fn count_n(number: usize, one: &'static str, many: &'static str) -> String {
    count(&json!(number), one, many)
}

fn finish(mut item: Item, flags: Vec<Flag>) -> Item {
    for flag in flags {
        item.add_flag(flag);
    }
    item.rescore();
    item
}

fn config(
    topic: &str,
    title: impl AsRef<str>,
    score: i64,
    text: impl AsRef<str>,
    detail: Option<&Map<String, Value>>,
    extra: Vec<Flag>,
) -> Item {
    let mut facts = Map::new();
    facts.insert("topic".into(), json!(topic));
    if let Some(detail) = detail {
        for (k, v) in detail {
            facts.insert(k.clone(), v.clone());
        }
    }
    let (title, text) = (title.as_ref(), text.as_ref());
    let mut item = Item::new("config", title, text);
    item.facts = facts;
    let mut flags = vec![Flag::new(topic, score, text)];
    flags.extend(extra);
    finish(item, flags)
}

fn facts(pairs: Vec<(&str, Value)>) -> Map<String, Value> {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn sorted_strings<'a>(values: impl IntoIterator<Item = &'a Value>) -> Vec<String> {
    values
        .into_iter()
        .map(str_of)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
