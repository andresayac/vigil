use serde_json::{Value, json};

use super::groups::*;

fn item(id: &str, title: &str, verdict: &str, code: &str) -> Value {
    json!({"id": id, "title": title, "kind": "config", "verdict": verdict, "flags": [{"code": code}]})
}

#[test]
fn findings_of_the_same_rule_are_grouped() {
    let mut items: Vec<Value> = (0..5)
        .map(|i| {
            item(
                &format!("t{i}"),
                &format!("Hidden task: \\Microsoft\\T{i}"),
                "review",
                "task_hidden",
            )
        })
        .collect();
    items.push(item("p", "Remote access agent: Parsec", "review", "rmm"));
    items.push(item("x", "Hidden task: \\Other", "remove", "task_hidden"));
    let found = groups(&items, &["t4".to_string()]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, "Hidden task");
    assert_eq!(found[0].1, ["t0", "t1", "t2", "t3"]);
    // Fewer than GROUP_MIN: no group.
    assert!(groups(&items[..2], &[]).is_empty());
}
