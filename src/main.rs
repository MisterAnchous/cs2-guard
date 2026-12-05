#![windows_subsystem = "windows"]

mod blackbox;
mod config;
mod logging;
mod snapshot;
mod state;
mod throttle;

use blackbox::Blackbox;
use config::{logical_cpu_count, Config};
use logging::Logger;
use snapshot::{name_matches, ProcInfo, SnapshotReader};
use state::GuardState;
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};
use throttle::RestoreOutcome;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Threading::{CreateMutexW, GetCurrentProcessId};

struct MutexGuard(HANDLE);

impl Drop for MutexGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn acquire_singleton_mutex() -> Option<MutexGuard> {
    let name: Vec<u16> = "Local\\cs2-guard-singleton\0".encode_utf16().collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        return None;
    }
    Some(MutexGuard(handle))
}

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn prune_dead_or_reused_state(
    procs: &[ProcInfo],
    state: &mut GuardState,
    logger: &mut Logger,
) -> bool {
    let before_len = state.throttled.len();
    state.throttled.retain(|&pid, saved| {
        procs.iter().any(|p| {
            p.pid == pid
                && name_matches(&p.name, &saved.name)
                && (saved.create_time == 0 || p.create_time == saved.create_time)
        })
    });
    logger.retain_pid_errors(|pid| procs.iter().any(|p| p.pid == pid));
    state.throttled.len() != before_len
}

fn apply_throttling(
    procs: &[ProcInfo],
    cfg: &Config,
    logical_cpus: u32,
    self_pid: u32,
    state: &mut GuardState,
    logger: &mut Logger,
) -> bool {
    let targets = snapshot::collect_targets(procs, cfg, self_pid);
    let mut changed = false;

    for target in targets {
        if state.throttled.contains_key(&target.pid) || logger.has_logged_pid(target.pid) {
            continue;
        }
        let parent_orig = state
            .throttled
            .get(&target.ppid)
            .filter(|p| p.create_time == 0 || target.create_time >= p.create_time)
            .cloned();

        if let Some(saved) = throttle::throttle_process(
            target,
            parent_orig.as_ref(),
            cfg,
            logical_cpus,
            logger,
        ) {
            logger.info(&format!(
                "throttled {} (pid={}, cores={:?}, cpu={}, io={})",
                target.name, target.pid, cfg.affinity_cores, cfg.cpu_priority, cfg.io_priority
            ));
            state.throttled.insert(target.pid, saved);
            changed = true;
        }
    }

    changed
}

fn restore_all(
    procs: &[ProcInfo],
    cfg: &Config,
    logical_cpus: u32,
    self_pid: u32,
    include_stragglers: bool,
    state: &mut GuardState,
    logger: &mut Logger,
) {
    let saved_list: Vec<_> = state.throttled.values().cloned().collect();
    let mut restored_count = 0usize;
    for saved in &saved_list {
        match throttle::restore_process(saved, procs, cfg, logger) {
            RestoreOutcome::Restored => {
                state.throttled.remove(&saved.pid);
                restored_count += 1;
            }
            RestoreOutcome::SkippedGoneOrMismatched => {
                state.throttled.remove(&saved.pid);
            }
            RestoreOutcome::OpenFailed => {
                // Keep in state.throttled until the PID disappears or a later restore succeeds.
            }
        }
    }

    // Also recover any short-lived child processes born after the previous tick that inherited
    // throttled affinity/priority before the game closed.
    let mut straggler_count = 0usize;
    if include_stragglers {
        for target in snapshot::collect_targets(procs, cfg, self_pid) {
            if state.throttled.contains_key(&target.pid) {
                continue;
            }
            if throttle::restore_inherited_straggler(target, cfg, logical_cpus, logger) {
                straggler_count += 1;
            }
        }
    }

    if restored_count > 0 || straggler_count > 0 {
        logger.info(&format!(
            "restored {restored_count} throttled process(es) and {straggler_count} inherited child(ren)"
        ));
    }
    state.active = false;
}

fn sample_blackbox_if_due(
    blackbox: &mut Blackbox,
    cfg: &Config,
    state: &GuardState,
    self_pid: u32,
    last_sample: &mut Option<Instant>,
) {
    if !cfg.blackbox.enabled {
        if last_sample.is_some() {
            blackbox.reset();
            *last_sample = None;
        }
        return;
    }

    let due = match last_sample {
        None => true,
        Some(prev) => prev.elapsed() >= Duration::from_millis(cfg.blackbox.sample_interval_ms),
    };
    if !due {
        return;
    }

    let mut exclude_pids: HashSet<u32> = state.throttled.keys().copied().collect();
    exclude_pids.insert(self_pid);
    blackbox.sample(&cfg.blackbox, &exclude_pids, &cfg.trigger_processes);
    *last_sample = Some(Instant::now());
}

fn main() {
    let Some(_mutex) = acquire_singleton_mutex() else {
        std::process::exit(0);
    };

    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => std::process::exit(1),
    };
    let base_dir = match exe_path.parent() {
        Some(p) => p.to_path_buf(),
        None => std::process::exit(1),
    };

    let rules_path = base_dir.join("rules.json");
    let logs_dir = base_dir.join("logs");
    let state_path = base_dir.join("state.json");

    let logical_cpus = logical_cpu_count();
    let self_pid = unsafe { GetCurrentProcessId() };
    let mut logger = Logger::new(&logs_dir);

    let mut last_rules_mtime = file_mtime(&rules_path);
    let mut cfg = match Config::load_from_file(&rules_path) {
        Ok(c) => c,
        Err(err) => {
            logger.warn(&format!(
                "failed to load rules.json at startup, using defaults: {err}"
            ));
            let mut default_cfg = Config::default();
            default_cfg.validate(logical_cpus);
            default_cfg
        }
    };

    logger.info(&format!(
        "cs2-guard started (pid={self_pid}, logical_cpus={logical_cpus}, triggers={:?})",
        cfg.trigger_processes
    ));

    let mut snapshot_reader = SnapshotReader::new();
    let mut state = GuardState::load(&state_path, &mut logger);
    let mut blackbox = Blackbox::new(logs_dir.clone());
    let mut last_blackbox_sample: Option<Instant> = None;
    let mut active = false;

    if let Ok(procs) = snapshot_reader.take() {
        let game_active = snapshot::is_trigger_active(&procs, &cfg);
        if !game_active {
            if !state.throttled.is_empty() || state.active {
                logger.info("restoring leftover state on startup (no trigger active)");
                restore_all(
                    &procs,
                    &cfg,
                    logical_cpus,
                    self_pid,
                    true,
                    &mut state,
                    &mut logger,
                );
                if let Err(e) = state.save_atomic(&state_path) {
                    logger.error(&format!("failed to save state.json: {e}"));
                }
            }
        } else {
            active = true;
            state.active = true;
            logger.info("trigger process active at startup; entering active mode");
            prune_dead_or_reused_state(&procs, &mut state, &mut logger);
            let _ = apply_throttling(&procs, &cfg, logical_cpus, self_pid, &mut state, &mut logger);
            if let Err(e) = state.save_atomic(&state_path) {
                logger.error(&format!("failed to save state.json: {e}"));
            }
            sample_blackbox_if_due(
                &mut blackbox,
                &cfg,
                &state,
                self_pid,
                &mut last_blackbox_sample,
            );
        }
    }

    loop {
        let interval_ms = if active {
            cfg.active_poll_interval_ms
        } else {
            cfg.poll_interval_ms
        };
        std::thread::sleep(Duration::from_millis(interval_ms));

        let procs = match snapshot_reader.take() {
            Ok(p) => p,
            Err(status) => {
                logger.error(&format!(
                    "NtQuerySystemInformation snapshot failed: ntstatus=0x{:08X}",
                    status as u32
                ));
                continue;
            }
        };

        let cur_mtime = file_mtime(&rules_path);
        if cur_mtime != last_rules_mtime {
            last_rules_mtime = cur_mtime;
            match Config::load_from_file(&rules_path) {
                Ok(new_cfg) => {
                    logger.info(&format!(
                        "reloaded rules.json (triggers={:?}, cores={:?}, cpu={}, io={})",
                        new_cfg.trigger_processes,
                        new_cfg.affinity_cores,
                        new_cfg.cpu_priority,
                        new_cfg.io_priority
                    ));
                    if active {
                        let old_cfg = cfg;
                        restore_all(
                            &procs,
                            &old_cfg,
                            logical_cpus,
                            self_pid,
                            true,
                            &mut state,
                            &mut logger,
                        );
                        logger.retain_pid_errors(|pid| state.throttled.contains_key(&pid));
                        cfg = new_cfg;

                        if snapshot::is_trigger_active(&procs, &cfg) {
                            state.active = true;
                            apply_throttling(
                                &procs,
                                &cfg,
                                logical_cpus,
                                self_pid,
                                &mut state,
                                &mut logger,
                            );
                        } else {
                            active = false;
                            blackbox.reset();
                            last_blackbox_sample = None;
                        }
                        if let Err(e) = state.save_atomic(&state_path) {
                            logger.error(&format!("failed to save state.json: {e}"));
                        }
                        if active {
                            sample_blackbox_if_due(
                                &mut blackbox,
                                &cfg,
                                &state,
                                self_pid,
                                &mut last_blackbox_sample,
                            );
                        }
                        continue;
                    }
                    cfg = new_cfg;
                }
                Err(err) => {
                    logger.error(&format!(
                        "invalid rules.json, keeping previous config: {err}"
                    ));
                }
            }
        }

        let now_active = snapshot::is_trigger_active(&procs, &cfg);

        if !active && now_active {
            active = true;
            state.active = true;
            logger.info("state transition: inactive -> active");
            apply_throttling(&procs, &cfg, logical_cpus, self_pid, &mut state, &mut logger);
            if let Err(e) = state.save_atomic(&state_path) {
                logger.error(&format!("failed to save state.json: {e}"));
            }
            sample_blackbox_if_due(
                &mut blackbox,
                &cfg,
                &state,
                self_pid,
                &mut last_blackbox_sample,
            );
        } else if active && now_active {
            let pruned = prune_dead_or_reused_state(&procs, &mut state, &mut logger);
            let added =
                apply_throttling(&procs, &cfg, logical_cpus, self_pid, &mut state, &mut logger);
            if pruned || added {
                if let Err(e) = state.save_atomic(&state_path) {
                    logger.error(&format!("failed to save state.json: {e}"));
                }
            }
            sample_blackbox_if_due(
                &mut blackbox,
                &cfg,
                &state,
                self_pid,
                &mut last_blackbox_sample,
            );
        } else if active && !now_active {
            logger.info("state transition: active -> inactive");
            restore_all(
                &procs,
                &cfg,
                logical_cpus,
                self_pid,
                true,
                &mut state,
                &mut logger,
            );
            if let Err(e) = state.save_atomic(&state_path) {
                logger.error(&format!("failed to save state.json: {e}"));
            }
            logger.retain_pid_errors(|pid| state.throttled.contains_key(&pid));
            blackbox.reset();
            last_blackbox_sample = None;
            active = false;
        } else if !state.throttled.is_empty() || state.active {
            let before_len = state.throttled.len();
            let before_active = state.active;
            restore_all(
                &procs,
                &cfg,
                logical_cpus,
                self_pid,
                false,
                &mut state,
                &mut logger,
            );
            if state.throttled.len() != before_len || state.active != before_active {
                if let Err(e) = state.save_atomic(&state_path) {
                    logger.error(&format!("failed to save state.json: {e}"));
                }
            }
            logger.retain_pid_errors(|pid| state.throttled.contains_key(&pid));
        }
    }
}
