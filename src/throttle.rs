use crate::config::Config;
use crate::logging::Logger;
use crate::snapshot::{is_protected, name_matches, ProcInfo};
use crate::state::SavedProcState;
use std::ffi::c_void;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED, HANDLE};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetPriorityClass, GetProcessAffinityMask, OpenProcess, SetPriorityClass,
    SetProcessAffinityMask, BELOW_NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS,
    NORMAL_PRIORITY_CLASS, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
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

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Single authoritative `OpenProcess` wrapper in the entire crate.
/// Always checks `is_protected(name, cfg)` and PID invariants BEFORE calling `OpenProcess`.
fn open_target_process(pid: u32, name: &str, cfg: &Config) -> Result<ProcessHandle, u32> {
    if pid == 0 || pid == 4 || pid == unsafe { GetCurrentProcessId() } {
        return Err(ERROR_ACCESS_DENIED);
    }
    if is_protected(name, cfg) {
        return Err(ERROR_ACCESS_DENIED);
    }
    let handle = unsafe {
        OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return Err(unsafe { GetLastError() });
    }
    Ok(ProcessHandle(handle))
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

/// Throttles a target process and returns its saved original settings.
pub fn throttle_process(
    proc_info: &ProcInfo,
    cfg: &Config,
    logical_cpus: u32,
    logger: &mut Logger,
) -> Option<SavedProcState> {
    let handle = match open_target_process(proc_info.pid, &proc_info.name, cfg) {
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
    let orig_affinity =
        if unsafe { GetProcessAffinityMask(handle.0, &mut orig_proc_mask, &mut sys_mask) } != 0 {
            Some(orig_proc_mask)
        } else {
            None
        };

    let raw_prio = unsafe { GetPriorityClass(handle.0) };
    let orig_priority_class = if raw_prio != 0 { Some(raw_prio) } else { None };
    let orig_io_priority = query_io_priority(handle.0);

    if let Some(target_mask) = cfg.affinity_mask(logical_cpus) {
        let effective_mask = if sys_mask != 0 {
            target_mask & sys_mask
        } else {
            target_mask
        };
        if effective_mask != 0 {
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
    }

    let target_prio = parse_cpu_priority(&cfg.cpu_priority);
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
        name: proc_info.name.clone(),
        orig_affinity,
        orig_priority_class,
        orig_io_priority,
    })
}

/// Restores original settings for a previously throttled process if it still exists in `procs`.
pub fn restore_process(
    saved: &SavedProcState,
    procs: &[ProcInfo],
    cfg: &Config,
    logger: &mut Logger,
) {
    let Some(live_proc) = procs.iter().find(|p| p.pid == saved.pid) else {
        return;
    };

    if !name_matches(&live_proc.name, &saved.name) {
        logger.warn(&format!(
            "skipping restore for pid={} (expected {}, found {})",
            saved.pid, saved.name, live_proc.name
        ));
        return;
    }

    let handle = match open_target_process(live_proc.pid, &live_proc.name, cfg) {
        Ok(h) => h,
        Err(err) => {
            logger.error(&format!(
                "OpenProcess restore failed for {} (pid={}): win32_err={err}",
                live_proc.name, live_proc.pid
            ));
            return;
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
}
