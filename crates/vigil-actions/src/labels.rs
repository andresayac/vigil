//! Names of the operations in History (the History page).

use vigil_i18n::{tl, tr};

/// Records Vigil writes that are not operations: (id, name).
const NOTICES: &[(&str, &str)] = &[(crate::datadir::MOVED_ASIDE_OP, tl!("Data folder moved aside"))];

/// The History name of an operation, in the current language; an unknown operation is shown by its id.
pub fn op_label(op: &str) -> String {
    known_op_label(op).map_or_else(|| op.to_string(), |label| tr!(label))
}

/// The History name of a known operation, in English (`None` for an unknown one).
pub fn known_op_label(op: &str) -> Option<&'static str> {
    let notice = || NOTICES.iter().find(|(id, _)| *id == op).map(|(_, label)| *label);
    crate::engine::op(op).map(|op| op.label).or_else(notice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        assert_eq!(op_label("file.quarantine"), "Quarantine file");
        assert_eq!(op_label("storage.recycle"), "Send to Recycle Bin");
        assert_eq!(op_label("new.op"), "new.op");
        assert_eq!(known_op_label("new.op"), None);
    }

    #[test]
    fn labels_follow_the_language() {
        assert_eq!(
            vigil_i18n::with_language("es", || op_label("service.disable")),
            "Deshabilitar servicio"
        );
        assert_eq!(
            vigil_i18n::with_language("zh", || op_label("file.quarantine")),
            "隔离文件"
        );
        assert_eq!(vigil_i18n::with_language("fr", || op_label("new.op")), "new.op");
        assert_eq!(known_op_label("file.quarantine"), Some("Quarantine file"));
    }
}
