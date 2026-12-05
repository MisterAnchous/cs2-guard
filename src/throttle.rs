use crate::config::Config;
use crate::logging::Logger;
use crate::snapshot::{is_protected, name_matches, ProcInfo};
use crate::state::SavedProcState;
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, FILETIME, HANDLE,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetPriorityClass, GetProcessAffinityMask, GetProcessTimes, OpenProcess,
    QueryFullProcessImageNameW, SetPriorityClass, SetProcessAffinityMask,
    BELOW_NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
};

const PROCESS_IO_PRIORITY: u32 = 33;
const IO_PRIORITY_VERY_LOW: u32 = 0;
const IO_PRIORITY_LOW: u32 = 1;
const IO_PRIORITY_NORMAL: u32 = 2;

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    fn NtSetInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *const c_void,
        process_information_length: u32,
    ) -> i32;
}

pub enum RestoreOutcome {
    Restored,
    SkippedGoneOrMismatched,
    OpenFailed,
}

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn filetime_to_i64(ft: FILETIME) -> i64 {
    ((ft.dwHighDateTime as i64) << 32) | (ft.dwLowDateTime as i64)
}

fn query_handle_basename(handle: HANDLE) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    let base = full.rsplit(['\\', '/']).next().unwrap_or(&full);
    Some(base.to_string())
}

fn query_handle_create_time(handle: HANDLE) -> Option<i64> {
    let mut creation: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
    let mut user: FILETIME = unsafe { std::mem::zeroed() };
    if unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return None;
    }
    Some(filetime_to_i64(creation))
}

/// Single authoritative `OpenProcess` wrapper in the entire crate.
/// Always checks `is_protected(expected_name, cfg)` and PID invariants BEFORE calling `OpenProcess`,
/// then re-verifies the live image name and creation time on the opened handle to close PID-reuse races.
fn open_target_process(
    pid: u32,
    expected_name: &str,
    expected_create_time: Option<i64>,
    cfg: &Config,
) -> Result<ProcessHandle, u32> {
    if pid == 0 || pid == 4 || pid == unsafe { GetCurrentProcessId() } {
        return Err(ERROR_ACCESS_DENIED);
    }
    if is_protected(expected_name, cfg) {
        return Err(ERROR_ACCESS_DENIED);
    }
    let raw = unsafe {
        OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return Err(unsafe { GetLastError() });
    }
    let handle = ProcessHandle(raw);

    let verified_name = match query_handle_basename(handle.0) {
        Some(live_name) => {
            if is_protected(&live_name, cfg) || !name_matches(&live_name, expected_name) {
                return Err(ERROR_ACCESS_DENIED);
            }
            true
        }
        None => false,
    };

    if let Some(exp_ct) = expected_create_time.filter(|&ct| ct != 0) {
        let Some(actual_ct) = query_handle_create_time(handle.0) else {
            return Err(ERROR_ACCESS_DENIED);
        };
        if actual_ct != exp_ct {
            return Err(ERROR_ACCESS_DENIED);
        }
    } else if !verified_name {
        return Err(ERROR_ACCESS_DENIED);
    }

    Ok(handle)
}

fn parse_cpu_priority(s: &str) -> u32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "idle" => IDLE_PRIORITY_CLASS,
        "below_normal" => BELOW_NORMAL_PRIORITY_CLASS,
        "normal" => NORMAL_PRIORITY_CLASS,
        _ => IDLE_PRIORITY_CLASS,
    }
}

fn parse_io_priority(s: &str) -> u32 {
    match s.trim().to_ascii_lowercase().as_str() {
        "very_low" => IO_PRIORITY_VERY_LOW,
        "low" => IO_PRIORITY_LOW,
        "normal" => IO_PRIORITY_NORMAL,
        _ => IO_PRIORITY_VERY_LOW,
    }
}

fn query_io_priority(handle: HANDLE) -> Option<u32> {
    let mut io_prio: u32 = 0;
    let mut ret_len: u32 = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_IO_PRIORITY,
            (&mut io_prio as *mut u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        )
    };
    if status >= 0 {
        Some(io_prio)
    } else {
        None
    }
}

fn set_io_priority(handle: HANDLE, io_prio: u32) -> Result<(), i32> {
    let status = unsafe {
        NtSetInformationProcess(
            handle,
            PROCESS_IO_PRIORITY,
            (&io_prio as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if status >= 0 {
        Ok(())
    } else {
        Err(status)
    }
}

fn matches_throttled_signature(
    proc_mask: Option<usize>,
    proc_prio: Option<u32>,
    effective_target_mask: Option<usize>,
    target_prio: u32,
) -> bool {
    match (effective_target_mask, target_prio != NORMAL_PRIORITY_CLASS) {
        (Some(tm), true) => proc_mask == Some(tm) && proc_prio == Some(target_prio),
        (Some(tm), false) => proc_mask == Some(tm),
        (None, true) => proc_prio == Some(target_prio),
        (None, false) => false,
    }
}

/// Determines original settings to save for `proc_info`.
/// If a parent in `state.throttled` exists, preserves the parent's originals instead of
/// recording child-inherited throttled values. Otherwise, clears suspected inherited values.
pub fn resolve_original_state(
    parent_orig: Option<&SavedProcState>,
    read_affinity: Option<usize>,
    read_prio: Option<u32>,
    read_io: Option<u32>,
    effective_target_mask: Option<usize>,
    target_prio: u32,
) -> (Option<usize>, Option<u32>, Option<u32>) {
    if let Some(parent) = parent_orig {
        return (
            parent.orig_affinity,
            parent.orig_priority_class,
            parent.orig_io_priority,
        );
    }

    if matches_throttled_signature(read_affinity, read_prio, effective_target_mask, target_prio) {
        return (None, None, None);
    }

    (read_affinity, read_prio, read_io)
}

/// Throttles a target process and returns its saved original settings.
pub fn throttle_process(
    proc_info: &ProcInfo,
    parent_orig: Option<&SavedProcState>,
    cfg: &Config,
    logical_cpus: u32,
    logger: &mut Logger,
) -> Option<SavedProcState> {
    let handle = match open_target_process(
        proc_info.pid,
        &proc_info.name,
        Some(proc_info.create_time),
        cfg,
    ) {
        Ok(h) => h,
        Err(err) => {
            logger.error_once_for_pid(
                proc_info.pid,
                &format!(
                    "OpenProcess failed for {} (pid={}): win32_err={err}",
                    proc_info.name, proc_info.pid
                ),
            );
            return None;
        }
    };

    let mut orig_proc_mask: usize = 0;
    let mut sys_mask: usize = 0;
    let read_affinity =
        if unsafe { GetProcessAffinityMask(handle.0, &mut orig_proc_mask, &mut sys_mask) } != 0 {
            Some(orig_proc_mask)
        } else {
            None
        };

    let raw_prio = unsafe { GetPriorityClass(handle.0) };
    let read_prio = if raw_prio != 0 { Some(raw_prio) } else { None };
    let read_io = query_io_priority(handle.0);

    let effective_target_mask = cfg.affinity_mask(logical_cpus).and_then(|target_mask| {
        let mask = if sys_mask != 0 {
            target_mask & sys_mask
        } else {
            target_mask
        };
        if mask != 0 {
            Some(mask)
        } else {
            None
        }
    });
    let target_prio = parse_cpu_priority(&cfg.cpu_priority);

    let (orig_affinity, orig_priority_class, orig_io_priority) = resolve_original_state(
        parent_orig,
        read_affinity,
        read_prio,
        read_io,
        effective_target_mask,
        target_prio,
    );

    if let Some(effective_mask) = effective_target_mask {
        if unsafe { SetProcessAffinityMask(handle.0, effective_mask) } == 0 {
            let err = unsafe { GetLastError() };
            logger.error_once_for_pid(
                proc_info.pid,
                &format!(
                    "SetProcessAffinityMask failed for {} (pid={}): win32_err={err}",
                    proc_info.name, proc_info.pid
                ),
            );
        }
    }

    if unsafe { SetPriorityClass(handle.0, target_prio) } == 0 {
        let err = unsafe { GetLastError() };
        logger.error_once_for_pid(
            proc_info.pid,
            &format!(
                "SetPriorityClass failed for {} (pid={}): win32_err={err}",
                proc_info.name, proc_info.pid
            ),
        );
    }

    let target_io = parse_io_priority(&cfg.io_priority);
    if let Err(status) = set_io_priority(handle.0, target_io) {
        logger.error_once_for_pid(
            proc_info.pid,
            &format!(
                "NtSetInformationProcess(IoPriority) failed for {} (pid={}): ntstatus=0x{:08X}",
                proc_info.name, proc_info.pid, status as u32
            ),
        );
    }

    Some(SavedProcState {
        pid: proc_info.pid,
        create_time: proc_info.create_time,
        name: proc_info.name.clone(),
        orig_affinity,
        orig_priority_class,
        orig_io_priority,
    })
}

/// Restores original settings for a previously throttled process if it still matches in `procs`.
pub fn restore_process(
    saved: &SavedProcState,
    procs: &[ProcInfo],
    cfg: &Config,
    logger: &mut Logger,
) -> RestoreOutcome {
    let Some(live_proc) = procs.iter().find(|p| p.pid == saved.pid) else {
        return RestoreOutcome::SkippedGoneOrMismatched;
    };

    if !name_matches(&live_proc.name, &saved.name)
        || (saved.create_time != 0 && live_proc.create_time != saved.create_time)
    {
        logger.warn(&format!(
            "skipping restore for pid={} (expected {} ct={}, found {} ct={})",
            saved.pid, saved.name, saved.create_time, live_proc.name, live_proc.create_time
        ));
        return RestoreOutcome::SkippedGoneOrMismatched;
    }

    let expected_ct = if saved.create_time != 0 {
        Some(saved.create_time)
    } else {
        Some(live_proc.create_time)
    };
    let handle = match open_target_process(live_proc.pid, &live_proc.name, expected_ct, cfg) {
        Ok(h) => h,
        Err(err) => {
            logger.error_once_for_pid(
                live_proc.pid,
                &format!(
                    "OpenProcess restore failed for {} (pid={}): win32_err={err}",
                    live_proc.name, live_proc.pid
                ),
            );
            return RestoreOutcome::OpenFailed;
        }
    };

    let mut cur_mask: usize = 0;
    let mut sys_mask: usize = 0;
    let has_sys_mask =
        unsafe { GetProcessAffinityMask(handle.0, &mut cur_mask, &mut sys_mask) } != 0;

    let restore_mask = saved.orig_affinity.or(if has_sys_mask && sys_mask != 0 {
        Some(sys_mask)
    } else {
        None
    });
    if let Some(mask) = restore_mask {
        if unsafe { SetProcessAffinityMask(handle.0, mask) } == 0 {
            let err = unsafe { GetLastError() };
            logger.error(&format!(
                "restore SetProcessAffinityMask failed for {} (pid={}): win32_err={err}",
                live_proc.name, live_proc.pid
            ));
        }
    }

    let restore_prio = saved.orig_priority_class.unwrap_or(NORMAL_PRIORITY_CLASS);
    if unsafe { SetPriorityClass(handle.0, restore_prio) } == 0 {
        let err = unsafe { GetLastError() };
        logger.error(&format!(
            "restore SetPriorityClass failed for {} (pid={}): win32_err={err}",
            live_proc.name, live_proc.pid
        ));
    }

    let restore_io = saved.orig_io_priority.unwrap_or(IO_PRIORITY_NORMAL);
    if let Err(status) = set_io_priority(handle.0, restore_io) {
        logger.error(&format!(
            "restore NtSetInformationProcess(IoPriority) failed for {} (pid={}): ntstatus=0x{:08X}",
            live_proc.name, live_proc.pid, status as u32
        ));
    }

    RestoreOutcome::Restored
}

/// Restores a child target that was spawned shortly before game exit and inherited throttled
/// affinity/priority without ever entering `state.json`. Returns `true` if restored.
pub fn restore_inherited_straggler(
    proc_info: &ProcInfo,
    cfg: &Config,
    logical_cpus: u32,
    logger: &mut Logger,
) -> bool {
    let Ok(handle) = open_target_process(
        proc_info.pid,
        &proc_info.name,
        Some(proc_info.create_time),
        cfg,
    ) else {
        return false;
    };

    let mut cur_mask: usize = 0;
    let mut sys_mask: usize = 0;
    let read_affinity =
        if unsafe { GetProcessAffinityMask(handle.0, &mut cur_mask, &mut sys_mask) } != 0 {
            Some(cur_mask)
        } else {
            None
        };

    let raw_prio = unsafe { GetPriorityClass(handle.0) };
    let read_prio = if raw_prio != 0 { Some(raw_prio) } else { None };

    let effective_target_mask = cfg.affinity_mask(logical_cpus).and_then(|target_mask| {
        let mask = if sys_mask != 0 {
            target_mask & sys_mask
        } else {
            target_mask
        };
        if mask != 0 {
            Some(mask)
        } else {
            None
        }
    });
    let target_prio = parse_cpu_priority(&cfg.cpu_priority);

    if !matches_throttled_signature(read_affinity, read_prio, effective_target_mask, target_prio) {
        return false;
    }

    if sys_mask != 0 && unsafe { SetProcessAffinityMask(handle.0, sys_mask) } == 0 {
        let err = unsafe { GetLastError() };
        logger.error(&format!(
            "straggler SetProcessAffinityMask failed for {} (pid={}): win32_err={err}",
            proc_info.name, proc_info.pid
        ));
    }
    if unsafe { SetPriorityClass(handle.0, NORMAL_PRIORITY_CLASS) } == 0 {
        let err = unsafe { GetLastError() };
        logger.error(&format!(
            "straggler SetPriorityClass failed for {} (pid={}): win32_err={err}",
            proc_info.name, proc_info.pid
        ));
    }
    if let Err(status) = set_io_priority(handle.0, IO_PRIORITY_NORMAL) {
        logger.error(&format!(
            "straggler NtSetInformationProcess(IoPriority) failed for {} (pid={}): ntstatus=0x{:08X}",
            proc_info.name, proc_info.pid, status as u32
        ));
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::take_snapshot;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[test]
    fn resolve_original_state_prefers_parent_and_detects_inherited_signature() {
        let parent = SavedProcState {
            pid: 100,
            create_time: 1000,
            name: "Antigravity.exe".to_string(),
            orig_affinity: Some(0xFFFF),
            orig_priority_class: Some(NORMAL_PRIORITY_CLASS),
            orig_io_priority: Some(IO_PRIORITY_NORMAL),
        };

        // Case (a): child inherits parent's true originals even though child itself looks throttled
        let resolved_a = resolve_original_state(
            Some(&parent),
            Some(0xFC00),
            Some(IDLE_PRIORITY_CLASS),
            Some(IO_PRIORITY_VERY_LOW),
            Some(0xFC00),
            IDLE_PRIORITY_CLASS,
        );
        assert_eq!(
            resolved_a,
            (
                Some(0xFFFF),
                Some(NORMAL_PRIORITY_CLASS),
                Some(IO_PRIORITY_NORMAL)
            )
        );

        // Case (b): no parent in state, but affinity + prio match throttled signature -> clear to None
        let resolved_b = resolve_original_state(
            None,
            Some(0xFC00),
            Some(IDLE_PRIORITY_CLASS),
            Some(IO_PRIORITY_VERY_LOW),
            Some(0xFC00),
            IDLE_PRIORITY_CLASS,
        );
        assert_eq!(resolved_b, (None, None, None));

        // Case (c): pre-existing Idle process on full affinity mask 0xFFFF -> preserved!
        let resolved_c = resolve_original_state(
            None,
            Some(0xFFFF),
            Some(IDLE_PRIORITY_CLASS),
            Some(IO_PRIORITY_NORMAL),
            Some(0xFC00),
            IDLE_PRIORITY_CLASS,
        );
        assert_eq!(
            resolved_c,
            (
                Some(0xFFFF),
                Some(IDLE_PRIORITY_CLASS),
                Some(IO_PRIORITY_NORMAL)
            )
        );
    }

    #[test]
    fn live_create_time_matches_snapshot_for_self() {
        let procs = take_snapshot().expect("snapshot failed");
        let self_pid = std::process::id();
        let snap_proc = procs.iter().find(|p| p.pid == self_pid).unwrap();
        let handle_ct = query_handle_create_time(unsafe { GetCurrentProcess() }).unwrap();
        assert_eq!(snap_proc.create_time, handle_ct);
    }
}
