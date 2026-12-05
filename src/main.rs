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
use snapshot::ProcInfo;
use state::GuardState;
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};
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
        if let Some(saved) = throttle::throttle_process(target, cfg, logical_cpus, logger) {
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
    state: &mut GuardState,
    logger: &mut Logger,
) {
    let saved_list: Vec<_> = state.throttled.values().cloned().collect();
    for saved in &saved_list {
        throttle::restore_process(saved, procs, cfg, logger);
    }
    if !saved_list.is_empty() {
        logger.info(&format!("restored {} throttled process(es)", saved_list.len()));
    }
    state.throttled.clear();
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
            logger.warn(&format!("failed to load rules.json at startup, using defaults: {err}"));
            let mut default_cfg = Config::default();
            default_cfg.validate(logical_cpus);
            default_cfg
        }
    };

    logger.info(&format!(
        "cs2-guard started (pid={self_pid}, logical_cpus={logical_cpus}, triggers={:?})",
        cfg.trigger_processes
    ));

    let mut state = GuardState::load(&state_path, &mut logger);
    let mut blackbox = Blackbox::new(logs_dir.clone());
    let mut last_blackbox_sample: Option<Instant> = None;
    let mut active = false;

    if let Ok(procs) = snapshot::take_snapshot() {
        let game_active = snapshot::is_trigger_active(&procs, &cfg);
        if !game_active {
            if !state.throttled.is_empty() || state.active {
                logger.info("restoring leftover state on startup (no trigger active)");
                restore_all(&procs, &cfg, &mut state, &mut logger);
                if let Err(e) = state.save_atomic(&state_path) {
                    logger.error(&format!("failed to save state.json: {e}"));
                }
            }
        } else {
            active = true;
            state.active = true;
            logger.info("trigger process active at startup; entering active mode");
            let live_pids: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
            state.throttled.retain(|pid, _| live_pids.contains(pid));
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
                    cfg = new_cfg;
                }
                Err(err) => {
                    logger.error(&format!("invalid rules.json, keeping previous config: {err}"));
                }
            }
        }

        let procs = match snapshot::take_snapshot() {
            Ok(p) => p,
            Err(err) => {
                logger.error(&format!("CreateToolhelp32Snapshot failed: win32_err={err}"));
                continue;
            }
        };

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
            let live_pids: HashSet<u32> = procs.iter().map(|p| p.pid).collect();
            let before_len = state.throttled.len();
            state.throttled.retain(|pid, _| live_pids.contains(pid));
            logger.retain_pid_errors(|pid| live_pids.contains(&pid));
            let pruned = state.throttled.len() != before_len;

            let added = apply_throttling(&procs, &cfg, logical_cpus, self_pid, &mut state, &mut logger);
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
            restore_all(&procs, &cfg, &mut state, &mut logger);
            if let Err(e) = state.save_atomic(&state_path) {
                logger.error(&format!("failed to save state.json: {e}"));
            }
            logger.clear_pid_errors();
            blackbox.reset();
            last_blackbox_sample = None;
            active = false;
        }
    }
}
