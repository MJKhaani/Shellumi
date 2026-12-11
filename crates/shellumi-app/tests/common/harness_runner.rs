use gpui::{App, AsyncApp};
use shellumi_app::ShellumiAssetSource;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarnessMode {
    Headless,
    Graphical,
}

impl HarnessMode {
    pub fn parse() -> Self {
        let args: Vec<String> = std::env::args().collect();
        for arg in &args {
            if arg == "--mode=graphical" || arg == "graphical" {
                return Self::Graphical;
            }
            if arg == "--mode=headless" || arg == "headless" {
                return Self::Headless;
            }
        }
        if let Ok(val) = std::env::var("SHELLUMI_HARNESS_MODE") {
            if val.eq_ignore_ascii_case("graphical") {
                return Self::Graphical;
            }
            if val.eq_ignore_ascii_case("headless") {
                return Self::Headless;
            }
        }
        Self::Headless
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Headless => "headless",
            Self::Graphical => "graphical",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum CaseStatus {
    Passed,
    Failed(String),
    Skipped(String),
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct CaseResult {
    pub name: String,
    pub status: CaseStatus,
}

#[allow(dead_code)]
pub struct TestLedger {
    pub harness_name: &'static str,
    pub mode: HarnessMode,
    pub cases: Vec<CaseResult>,
    pub current_case: Option<String>,
    pub assertions_expected: Option<usize>,
    pub cleanup_completed: bool,
    pub quit_requested: bool,
    pub failure_reason: Option<String>,
}

impl TestLedger {
    pub fn new(harness_name: &'static str, mode: HarnessMode) -> Self {
        Self {
            harness_name,
            mode,
            cases: Vec::new(),
            current_case: None,
            assertions_expected: None,
            cleanup_completed: false,
            quit_requested: false,
            failure_reason: None,
        }
    }

    pub fn start_case(&mut self, name: &str) {
        self.current_case = Some(name.to_string());
        eprintln!("CASE_STARTED name={name}");
    }

    pub fn pass_case(&mut self, name: &str) {
        self.cases.push(CaseResult {
            name: name.to_string(),
            status: CaseStatus::Passed,
        });
        eprintln!("CASE_PASSED name={name}");
        self.current_case = None;
    }

    pub fn fail_case(&mut self, name: &str, reason: &str) {
        self.cases.push(CaseResult {
            name: name.to_string(),
            status: CaseStatus::Failed(reason.to_string()),
        });
        eprintln!("CASE_FAILED name={name} reason={reason}");
        if self.failure_reason.is_none() {
            self.failure_reason = Some(format!("case '{name}' failed: {reason}"));
        }
        self.current_case = None;
    }

    #[allow(dead_code)]
    pub fn skip_case(&mut self, name: &str, reason: &str) {
        self.cases.push(CaseResult {
            name: name.to_string(),
            status: CaseStatus::Skipped(reason.to_string()),
        });
        eprintln!("CASE_SKIPPED name={name} reason={reason}");
        self.current_case = None;
    }

    pub fn passed_count(&self) -> usize {
        self.cases
            .iter()
            .filter(|c| matches!(c.status, CaseStatus::Passed))
            .count()
    }

    pub fn failed_count(&self) -> usize {
        self.cases
            .iter()
            .filter(|c| matches!(c.status, CaseStatus::Failed(_)))
            .count()
    }

    pub fn mark_assertions_completed(&mut self, expected: usize) {
        self.assertions_expected = Some(expected);
        let passed = self.passed_count();
        eprintln!("ASSERTIONS_COMPLETED passed={passed} expected={expected}");
        if passed < expected && self.failure_reason.is_none() {
            self.failure_reason = Some(format!(
                "assertion count mismatch: {passed} passed, expected {expected}"
            ));
        }
    }

    pub fn mark_cleanup_completed(&mut self) {
        self.cleanup_completed = true;
        eprintln!("CLEANUP_COMPLETED");
    }

    pub fn mark_quit_requested(&mut self) {
        self.quit_requested = true;
        eprintln!("QUIT_REQUESTED");
    }

    pub fn is_success(&self) -> bool {
        if self.failed_count() > 0 {
            return false;
        }
        if let Some(expected) = self.assertions_expected {
            if self.passed_count() < expected {
                return false;
            }
        } else {
            return false;
        }
        if !self.cleanup_completed || !self.quit_requested {
            return false;
        }
        self.failure_reason.is_none()
    }

    #[allow(dead_code)]
    pub fn run_case<F>(&mut self, name: &str, f: F) -> bool
    where
        F: FnOnce() + std::panic::UnwindSafe,
    {
        self.start_case(name);
        match std::panic::catch_unwind(f) {
            Ok(()) => {
                self.pass_case(name);
                true
            }
            Err(payload) => {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    s.to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "assertion panic".to_string()
                };
                self.fail_case(name, &msg);
                false
            }
        }
    }
}

// The monitoring harness additionally tests behavior across app transactions.
#[allow(dead_code)]
pub fn run_harness<F>(name: &'static str, test_fn: F)
where
    F: FnOnce(&mut App, &mut TestLedger) + Send + 'static,
{
    run_harness_with_app_updates(name, |cx, ledger| {
        cx.update(|cx| test_fn(cx, ledger))
            .expect("foreground app update");
    });
}

/// Run foreground checks that may need separate app updates so GPUI can
/// deliver deferred notifications between the same actions a user performs.
pub fn run_harness_with_app_updates<F>(name: &'static str, test_fn: F)
where
    F: FnOnce(&mut AsyncApp, &mut TestLedger) + Send + 'static,
{
    // 1. Setup isolated ephemeral configuration
    std::env::set_var("SHELLUMI_CREDENTIAL_STORE", "ephemeral");
    let temp_data = tempfile::tempdir().expect("Failed to create temporary harness data root");
    std::env::set_var("SHELLUMI_DATA_DIR", temp_data.path());

    let mode = HarnessMode::parse();
    eprintln!("HARNESS_START name={name} mode={}", mode.as_str());

    // 2. Display check for graphical mode on Linux
    if mode == HarnessMode::Graphical && cfg!(target_os = "linux") {
        let has_display =
            std::env::var("DISPLAY").is_ok() || std::env::var("WAYLAND_DISPLAY").is_ok();
        if !has_display {
            eprintln!(
                "HARNESS_ERROR: Graphical mode requested for {name} but neither DISPLAY nor WAYLAND_DISPLAY is set (G09)"
            );
            std::process::exit(1);
        }
    }

    // 3. Create GPUI application based on selected mode
    let backend_str = match mode {
        HarnessMode::Headless => "headless",
        HarnessMode::Graphical => "graphical",
    };

    let ledger = Arc::new(Mutex::new(TestLedger::new(name, mode)));
    let ledger_for_app = Arc::clone(&ledger);

    let mut app = match mode {
        HarnessMode::Headless => gpui::Application::headless(),
        HarnessMode::Graphical => gpui::Application::new(),
    };
    app = app.with_assets(ShellumiAssetSource::new());

    eprintln!("APP_INITIALIZED backend={backend_str}");

    // 4. Run application with foreground-scheduled test dispatch
    app.run(move |cx| {
        let ledger_fg = Arc::clone(&ledger_for_app);
        cx.spawn(async move |mut async_cx| {
            eprintln!("FOREGROUND_TASK_STARTED");
            let mut guard = ledger_fg.lock().unwrap();

            // Run test closure with panic protection
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                test_fn(&mut async_cx, &mut guard);
            }));

            if let Err(payload) = outcome {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    s.to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unhandled panic in test closure".to_string()
                };
                eprintln!("FOREGROUND_TASK_PANIC: {msg}");
                if let Some(curr) = guard.current_case.take() {
                    guard.fail_case(&curr, &msg);
                } else if guard.failure_reason.is_none() {
                    guard.failure_reason = Some(msg);
                }
            }

            // If test closure didn't mark quit, mark it now
            if !guard.quit_requested {
                guard.mark_quit_requested();
            }

            #[cfg(target_os = "macos")]
            {
                eprintln!("EVENT_LOOP_RETURNED");
                if guard.is_success() {
                    eprintln!("HARNESS_PASS name={}", guard.harness_name);
                } else {
                    let reason = guard
                        .failure_reason
                        .as_deref()
                        .unwrap_or("assertions failed or ledger incomplete");
                    eprintln!(
                        "HARNESS_FAIL name={}: {reason} (passed={}, failed={})",
                        guard.harness_name,
                        guard.passed_count(),
                        guard.failed_count()
                    );
                    std::process::exit(1);
                }
            }

            drop(guard);
            if let Err(e) = async_cx.update(|cx| cx.quit()) {
                eprintln!("FOREGROUND_UPDATE_ERROR: {e:?}");
                let mut guard = ledger_fg.lock().unwrap();
                if guard.failure_reason.is_none() {
                    guard.failure_reason = Some(format!("foreground update error: {e:?}"));
                }
            }
        })
        .detach();
    });

    #[cfg(not(target_os = "macos"))]
    {
        eprintln!("EVENT_LOOP_RETURNED");

        let final_guard = ledger.lock().unwrap();
        if final_guard.is_success() {
            eprintln!("HARNESS_PASS name={name}");
            std::process::exit(0);
        } else {
            let reason = final_guard
                .failure_reason
                .as_deref()
                .unwrap_or("one or more test assertions failed or ledger was incomplete");
            eprintln!(
                "HARNESS_FAIL name={name}: {reason} (passed={}, failed={})",
                final_guard.passed_count(),
                final_guard.failed_count()
            );
            std::process::exit(1);
        }
    }
}
