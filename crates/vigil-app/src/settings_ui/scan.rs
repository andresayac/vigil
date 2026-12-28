//! Scan and safety: the days of event logs, VirusTotal and the restore point.

use gpui_kit::{Context, Div, IntoElement, ParentElement};

use vigil_core::settings::View;

use crate::i18n::{t, tn};
use crate::theme::Tokens;
use crate::ui::kit::{self};
use crate::ui::{self};

use super::*;

impl SettingsView {
    /// The scan: how far back it reads, VirusTotal, and the restore point before a change.
    pub(super) fn scan(&self, draft: &View, cx: &mut Context<Self>, tk: &Tokens) -> Div {
        let mut body = column();
        body = body.child(kit::h3(t("settings.scan")));
        body = body.child(
            self.row(
                t("settings.eventLogs"),
                Some(t("settings.eventLogsNote")),
                ui::segmented(
                    "se-days",
                    t("settings.eventLogs"),
                    [7u32, 14, 30, 60, 90]
                        .iter()
                        .map(|d| (*d, tn("common.days", u64::from(*d), &[])))
                        .collect(),
                    draft.days,
                    Self::draft_set(cx, |d, v| d.days = v),
                    tk,
                )
                .into_any_element(),
                tk,
            ),
        );
        body = body.child(self.switch(
            "se-vt",
            (t("settings.virustotal"), t("settings.virustotalNote")),
            draft.virustotal,
            Self::draft_set(cx, |d, on| d.virustotal = on),
            tk,
        ));
        body = body.child(self.secret("virustotal", t("settings.virustotalKey"), None, cx, tk));

        body = body.child(kit::h3(t("settings.safety")));
        body = body.child(self.switch(
            "se-restore",
            (t("settings.restorePoint"), t("settings.restorePointNote")),
            draft.restore_point,
            Self::draft_set(cx, |d, on| d.restore_point = on),
            tk,
        ));
        body
    }
}
