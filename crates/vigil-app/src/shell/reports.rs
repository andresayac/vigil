//! Opening a saved report and exporting the current one (the More menu).

use std::sync::Arc;

use gpui_kit::{AppContext as _, Context, PathPromptOptions, Window};

use super::Shell;
use crate::app::Report;
use crate::i18n::{t, tf};
use crate::ui::Severity;

impl Shell {
    /// "Open report…": a saved `*-report.json` becomes the current report. Outside this copy's own
    /// scans folder it is opened to look at only (the core plans nothing from it), and every page
    /// reads the new report at once.
    pub(super) fn open_report(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(core) = self.core.clone() else {
            self.say(Severity::Info, t("app.demoNoActions"), cx);
            return;
        };
        let picked = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(t("menu.openReport").into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = picked.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            let reader = Arc::clone(&core);
            let result = cx
                .background_spawn(async move { vigil_core::api::open_report(&reader, &path) })
                .await;
            let _ = this.update(cx, |shell, cx| {
                shell.notice = Some(match &result {
                    Ok(view) if view.as_ref().is_some_and(|v| v.get("viewOnly").is_some()) => {
                        (Severity::Warning, t("app.reportOpenedViewOnly"))
                    }
                    Ok(_) => (Severity::Success, t("app.reportOpened")),
                    Err(error) => (Severity::Error, error.clone()),
                });
                // The pages drop what they showed of the previous report (items, plans).
                if result.is_ok() {
                    let core = Some(Arc::clone(&core));
                    shell.report.update(cx, |_, cx| Report::reload(core, cx));
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// "Export HTML report…": the current report as a standalone HTML file. It is drawn up and
    /// written off the UI thread (a report has thousands of findings).
    pub(super) fn export_html(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(core) = self.core.clone() else {
            self.say(Severity::Info, t("app.demoNoActions"), cx);
            return;
        };
        cx.spawn_in(window, async move |this, cx| {
            let made = cx.background_spawn(async move { core.report_html() }).await;
            let (html, name) = match made {
                Ok(made) => made,
                Err(error) => {
                    let _ = this.update(cx, |shell, cx| shell.say(Severity::Error, error, cx));
                    return;
                }
            };
            let documents = vigil_sys::paths::documents().unwrap_or_default();
            let Ok(picked) = cx.update(|_, cx| cx.prompt_for_new_path(&documents, Some(&name))) else {
                return;
            };
            let Ok(Ok(Some(path))) = picked.await else { return };
            let shown = path.display().to_string();
            let result = cx
                .background_spawn(async move { vigil_core::export::write_user_file(&path, html.as_bytes()) })
                .await;
            let _ = this.update(cx, |shell, cx| match result {
                Ok(()) => shell.say(Severity::Success, tf("menu.exported", &[("path", &shown)]), cx),
                Err(error) => shell.say(
                    Severity::Error,
                    tf("findings.exportFailed", &[("error", &error.to_string())]),
                    cx,
                ),
            });
        })
        .detach();
    }
}
