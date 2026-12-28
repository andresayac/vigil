use super::treemap::{Layout, TREEMAP_BOX, squarify};

#[test]
fn a_folder_is_laid_out_once_largest_first() {
    let node = serde_json::json!({
        "size": 100.0,
        "other": 5.0,
        "children": [
            {"name": "small", "size": 10.0, "isDir": false},
            {"name": "big", "size": 60.0, "isDir": true, "children": [{"name": "x", "size": 60.0}]},
            {"name": "empty", "size": 0.0, "isDir": true},
            {"name": "mid", "size": 25.0, "isDir": true},
        ]
    });
    let layout = Layout::of(&node);
    assert_eq!(layout.order, vec![1, 3, 0, 2]);
    // Empty entries get no tile; "other" is the last, smallest one.
    let tiles: Vec<Option<usize>> = layout.tiles.iter().map(|t| t.child).collect();
    assert_eq!(tiles, vec![Some(1), Some(3), Some(0), None]);
    let area: f64 = layout.tiles.iter().map(|t| t.rect.2 * t.rect.3).sum();
    assert!((area - TREEMAP_BOX.0 * TREEMAP_BOX.1).abs() < 1e-9);
    assert_eq!(Layout::of(&serde_json::json!({"children": []})), Layout::default());
}

#[test]
fn treemap_fills_the_box() {
    let rects = squarify(&[6.0, 6.0, 4.0, 3.0, 2.0, 2.0, 1.0], 6.0, 4.0);
    let area: f64 = rects.iter().map(|r| r.2 * r.3).sum();
    assert!((area - 24.0).abs() < 1e-9);
    assert!(
        rects
            .iter()
            .all(|r| r.0 >= -1e-9 && r.1 >= -1e-9 && r.0 + r.2 <= 6.0 + 1e-9 && r.1 + r.3 <= 4.0 + 1e-9)
    );
}
