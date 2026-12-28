use serde_json::{Value, json};
use vigil_i18n::tl;

use super::config::*;
use super::inventory::*;
use super::*;

#[test]
fn patterns_compile() {
    for rx in [
        &*SENSITIVE_HOST,
        &*PSEUDO_PROCESSES,
        &*DNS_MINING,
        &*DNS_DYNAMIC,
        &*RISKY_POLICIES,
        &*BROAD_EXCLUSION,
        &*CN_RE,
        &*STORE_UPDATE,
    ] {
        assert!(rx.is_valid());
    }
}

#[test]
fn counts_and_dates() {
    assert_eq!(count(&json!(1), tl!("{0} time"), tl!("{0} times")), "1 time");
    assert_eq!(count(&json!(3), tl!("{0} entry"), tl!("{0} entries")), "3 entries");
    assert_eq!(count(&Value::Null, tl!("{0} time"), tl!("{0} times")), "None times");
    assert!(days_since(&json!("2000-01-01")).is_some_and(|d| d > 9000));
    assert_eq!(days_since(&json!("not a date")), None);
}
