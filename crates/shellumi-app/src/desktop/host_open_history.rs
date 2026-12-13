//! Bounded per-window history for the group Inspector's saved-host shortcuts.
use std::collections::{HashMap, HashSet, VecDeque};

const HISTORY_LIMIT: usize = 256;
const SHORTCUT_LIMIT: usize = 5;

#[derive(Default)]
pub(crate) struct HostOpenHistory {
    vault: String,
    opens: VecDeque<i64>,
}

impl HostOpenHistory {
    pub(crate) fn record(&mut self, vault: &str, host: i64) {
        if self.vault != vault {
            self.vault = vault.to_owned();
            self.opens.clear();
        }
        if self.opens.len() == HISTORY_LIMIT {
            self.opens.pop_front();
        }
        self.opens.push_back(host);
    }

    pub(crate) fn top(&self, vault: &str, members: impl Iterator<Item = i64>) -> Vec<i64> {
        if vault != self.vault {
            return Vec::new();
        }
        let members: HashSet<_> = members.collect();
        let mut scores = HashMap::<i64, (usize, usize)>::new();
        for (index, &host) in self.opens.iter().enumerate() {
            if members.contains(&host) {
                let score = scores.entry(host).or_default();
                score.0 += 1;
                score.1 = index;
            }
        }
        let mut ranked: Vec<_> = scores.into_iter().collect();
        ranked.sort_unstable_by_key(|(_, score)| std::cmp::Reverse(*score));
        ranked
            .into_iter()
            .take(SHORTCUT_LIMIT)
            .map(|(id, _)| id)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_shortcuts_rank_by_frequency_then_recency_and_limit_results() {
        let mut history = HostOpenHistory::default();
        for host in [1, 2, 3, 4, 5, 6, 1, 2, 99, 99, 99] {
            history.record("A", host);
        }
        assert_eq!(history.top("A", 1..=8), [2, 1, 6, 5, 4]);
        assert!(history.top("B", 1..=8).is_empty());
        assert!(history.top("A", 7..=8).is_empty());
        history.record("B", 1);
        assert!(history.top("A", 1..=8).is_empty());
        assert_eq!(history.top("B", 1..=8), [1]);
    }

    #[test]
    fn group_shortcut_history_bounds_retained_requests() {
        let mut history = HostOpenHistory::default();
        history.record("A", 1);
        for _ in 0..HISTORY_LIMIT {
            history.record("A", 2);
        }
        assert_eq!(history.top("A", 1..=2), [2]);
    }
}
