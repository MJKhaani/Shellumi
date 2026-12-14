//! Device-local scheduling for the selected, unlocked personal vault.
use super::*;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

#[derive(Default)]
pub(crate) struct DriveAutoState {
    started: bool,
    clock: DriveAutoClock,
    pub(super) cancellation: Option<Arc<AtomicBool>>,
}

#[derive(Default)]
struct DriveAutoClock {
    policy: Option<(String, Duration)>,
    next: Option<Instant>,
}

impl DriveAutoClock {
    fn due(&mut self, now: Instant, state: Option<(&str, Duration)>, busy: bool) -> bool {
        let Some((vault, interval)) = state else {
            *self = Self::default();
            return false;
        };
        match &self.policy {
            Some((current, previous)) if current == vault && *previous == interval => {}
            Some((current, _)) if current == vault => {
                self.policy = Some((vault.to_owned(), interval));
                self.next = Some(now + interval);
            }
            _ => {
                self.policy = Some((vault.to_owned(), interval));
                self.next = Some(now);
            }
        }
        if !busy && self.next.is_some_and(|next| now >= next) {
            self.next = Some(now + interval);
            return true;
        }
        false
    }

    fn completed(&mut self, now: Instant) {
        if let Some((_, interval)) = self.policy {
            self.next = Some(now + interval);
        }
    }
}

impl DriveAutoState {
    pub(crate) fn cancel(&mut self) {
        if let Some(token) = self.cancellation.take() {
            token.store(true, Ordering::Release);
        }
        self.clock = DriveAutoClock::default();
    }
}

impl Shellumi {
    pub(crate) fn eligible_drive_auto_vault(&self) -> bool {
        self.drive_consent
            .as_ref()
            .is_some_and(|(vault, enabled)| *enabled && vault == &self.active_vault_id)
            && self.available_vaults.iter().any(|vault| {
                vault.id == self.active_vault_id && !vault.is_remote && !vault.is_locked
            })
    }

    pub(crate) fn ensure_drive_auto_timer(&mut self, cx: &mut Context<Self>) {
        if self.drive_auto.started {
            return;
        }
        self.drive_auto.started = true;
        cx.spawn(async move |weak, cx| loop {
            if weak.update(cx, |app, cx| app.tick_drive_auto(cx)).is_err() {
                break;
            }
            cx.background_executor().timer(Duration::from_secs(2)).await;
        })
        .detach();
    }

    fn tick_drive_auto(&mut self, cx: &mut Context<Self>) {
        let registry = shellumi_storage::LEGACY_LOCAL_VAULT_ID;
        let eligible = self.eligible_drive_auto_vault()
            && self.unlock_vault_modal.is_none()
            && self.setup_wizard_modal.is_none()
            && self.active_vault_keys.contains_key(&self.active_vault_id)
            && self
                .available_vaults
                .iter()
                .any(|vault| vault.id == registry && !vault.is_locked);
        let interval = eligible
            .then(|| {
                self.desktop
                    .preferences
                    .drive_auto_sync_interval(&self.active_vault_id)
            })
            .flatten()
            .map(|minutes| Duration::from_secs(u64::from(minutes) * 60));
        if interval.is_none() {
            self.drive_auto.cancel();
            return;
        }
        // An unresolved conflict requires manual review. Never choose a winner
        // or repeatedly reopen the dialog on a timer.
        let busy = !matches!(self.hosts, HostState::Loaded(_))
            || self.desktop.busy
            || self.drive_sync_in_progress
            || self.conflict_modal.is_some()
            || matches!(self.sync_status, AppSyncStatus::Conflict { .. });
        let due = self.drive_auto.clock.due(
            Instant::now(),
            interval.map(|interval| (self.active_vault_id.as_str(), interval)),
            busy,
        );
        if due {
            self.trigger_automatic_drive_sync(cx);
        }
    }

    pub(super) fn record_drive_sync_completion(&mut self) {
        self.drive_auto.cancellation = None;
        self.drive_auto.clock.completed(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_drive_runs_at_startup_and_after_selected_interval() {
        let mut clock = DriveAutoClock::default();
        let t = Instant::now();
        let period = Duration::from_secs(300);
        let enabled = Some(("vault", period));
        assert!(!clock.due(t, None, false));
        assert!(!clock.due(t, enabled, true));
        assert!(clock.due(t, enabled, false));
        assert!(!clock.due(t, enabled, false));
        let finished = t + Duration::from_secs(2);
        clock.completed(finished);
        assert!(!clock.due(t + period, enabled, false));
        assert!(clock.due(finished + period, enabled, false));
        assert!(!clock.due(finished + period, None, false));
        assert!(clock.due(finished + period, enabled, false));
    }

    #[test]
    fn drive_interval_change_and_vault_switch_reschedule() {
        let mut clock = DriveAutoClock::default();
        let t = Instant::now();
        let old = Duration::from_secs(300);
        let new = Duration::from_secs(900);
        assert!(clock.due(t, Some(("a", old)), false));
        assert!(!clock.due(t, Some(("a", new)), false));
        assert!(!clock.due(t + old, Some(("a", new)), false));
        assert!(clock.due(t + old, Some(("b", new)), false));
    }
}
