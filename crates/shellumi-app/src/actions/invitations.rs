//! Invitations actions.
use super::*;

impl Shellumi {
    pub(crate) fn open_invite_modal(&mut self, cx: &mut Context<Self>) {
        let initial_email = cx.new(|cx| TextInput::new(cx, "", "Email"));
        self.invite_modal = Some(InviteTeamModalState {
            emails: vec![initial_email],
            status_message: None,
        });
        self.profile_menu_open = false;
        cx.notify();
    }

    pub(crate) fn invite_modal_add_row(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.invite_modal {
            let new_email = cx.new(|cx| TextInput::new(cx, "", "Email"));
            modal.emails.push(new_email);
            cx.notify();
        }
    }

    pub(crate) fn invite_modal_submit(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = &self.invite_modal else { return; };
        let email = modal.emails.iter().map(|input| input.read(cx).value().trim().to_string())
            .find(|email| !email.is_empty());
        let Some(email) = email else { return; };
        if !self.is_active_vault_remote() {
            if let Some(modal) = &mut self.invite_modal {
                modal.status_message = Some("Select a server-backed team vault to invite members. No invitation has been sent.".into());
            }
            cx.notify();
            return;
        }
        if self.inspector_coordinator.is_dirty() {
            if let Some(modal) = &mut self.invite_modal {
                modal.status_message = Some("Finish the current inspector draft first.".into());
            }
            cx.notify();
            return;
        }
        self.invite_modal = None;
        self.open_team_inspector_mode(None, crate::ui::inspector::InspectorMode::Create, cx);
        if let Some(form) = &self.team_form {
            let input = form.email.clone();
            input.update(cx, |input, cx| input.set_value(&email, cx));
        }
        self.invalidate_layout();
        cx.notify();
    }
}
