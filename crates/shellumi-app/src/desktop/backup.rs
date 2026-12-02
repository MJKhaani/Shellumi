//! Shared local encrypted backup controls used by Synchronization settings.
use super::*;

impl Shellumi {
    pub(super) fn encrypted_backup_controls(&self, cx: &mut Context<Self>) -> gpui::Div {
        panel()
            .flex()
            .flex_col()
            .gap_3()
            .child(heading("Encrypted local backups"))
            .child(muted(
                "Export a password-protected backup of the active local vault. Legacy restore merges records; nested-group inventory restore requires an empty matching local vault and excludes device-local credentials.",
            ))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        primary("export-vault-backup", "Export encrypted backup…")
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.edit_library_item(EditorKind::ExportBackup, None, cx);
                            })),
                    )
                    .child(
                        button("restore-vault-backup", "Restore encrypted backup…")
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.edit_library_item(EditorKind::RestoreBackup, None, cx);
                            })),
                    ),
            )
    }
}
