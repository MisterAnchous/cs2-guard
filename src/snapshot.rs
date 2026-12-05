use crate::config::Config;
use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::size_of;
use windows_sys::Win32::Foundation::{NTSTATUS, UNICODE_STRING};

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC0000004u32 as i32;
const INITIAL_QUERY_BUFFER_BYTES: usize = 512 * 1024;
const MAX_QUERY_BUFFER_BYTES: usize = 256 * 1024 * 1024;
const MAX_QUERY_RETRIES: usize = 16;

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut core::ffi::c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
}

/// Windows x64 `SYSTEM_PROCESS_INFORMATION` layout (0x100 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct SystemProcessInformation {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UNICODE_STRING,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

const _: () = assert!(size_of::<SystemProcessInformation>() == 0x100);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub create_time: i64,
    pub name: String,
}

/// Hardcoded protected process names (always compared case-insensitively).
const PROTECTED_PROCESSES: &[&str] = &[
    "cs2.exe",
    "steam.exe",
    "steamservice.exe",
    "steamwebhelper.exe",
    "steamerrorreporter.exe",
    "gameoverlayui.exe",
    "faceit.exe",
    "faceitclient.exe",
    "faceitservice.exe",
    "faceit_ac.exe",
    "faceitac.exe",
    "system",
    "idle",
    "registry",
    "memory compression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "audiodg.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "sgrmbroker.exe",
    "spoolsv.exe",
    "explorer.exe",
    "ctfmon.exe",
    "conhost.exe",
];

fn strip_exe(name: &str) -> &str {
    let bytes = name.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// Compares process names case-insensitively, matching both with and without `.exe`.
pub fn name_matches(proc_name: &str, pattern: &str) -> bool {
    if proc_name.is_empty() || pattern.is_empty() {
        return false;
    }
    proc_name.eq_ignore_ascii_case(pattern)
        || strip_exe(proc_name).eq_ignore_ascii_case(strip_exe(pattern))
}

/// Single authoritative check whether a process name is protected from any `OpenProcess` call.
/// Config can only extend this list via `trigger_processes` and `extra_protected`.
pub fn is_protected(name: &str, cfg: &Config) -> bool {
    if name.is_empty() {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    let lower_stripped = strip_exe(&lower);

    if PROTECTED_PROCESSES
        .iter()
        .any(|&p| p == lower || strip_exe(p) == lower_stripped)
    {
        return true;
    }
    if cfg
        .trigger_processes
        .iter()
        .any(|t| name_matches(name, t))
    {
        return true;
    }
    cfg.extra_protected
        .iter()
        .any(|p| name_matches(name, p))
}

/// Reusable buffer for `NtQuerySystemInformation(SystemProcessInformation)` snapshots.
pub struct SnapshotReader {
    buf: Vec<u64>,
}

impl SnapshotReader {
    pub fn new() -> Self {
        Self {
            buf: vec![0u64; INITIAL_QUERY_BUFFER_BYTES.div_ceil(size_of::<u64>())],
        }
    }

    pub fn take(&mut self) -> Result<Vec<ProcInfo>, NTSTATUS> {
        let mut returned_len: u32 = 0;

        for _ in 0..MAX_QUERY_RETRIES {
            let buf_bytes = self.buf.len() * size_of::<u64>();
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PROCESS_INFORMATION_CLASS,
                    self.buf.as_mut_ptr().cast(),
                    buf_bytes as u32,
                    &mut returned_len,
                )
            };

            if status >= 0 {
                let valid_bytes = if (returned_len as usize) > 0
                    && (returned_len as usize) <= buf_bytes
                {
                    returned_len as usize
                } else {
                    buf_bytes
                };
                return Ok(parse_system_process_info(&self.buf, valid_bytes));
            }

            if status != STATUS_INFO_LENGTH_MISMATCH {
                return Err(status);
            }

            let next_bytes = ((returned_len as usize).max(buf_bytes * 2) + 64 * 1024)
                .min(MAX_QUERY_BUFFER_BYTES);
            if next_bytes <= buf_bytes {
                return Err(status);
            }
            self.buf.resize(next_bytes.div_ceil(size_of::<u64>()), 0);
        }

        Err(STATUS_INFO_LENGTH_MISMATCH)
    }
}

fn parse_system_process_info(buf: &[u64], valid_bytes: usize) -> Vec<ProcInfo> {
    let mut procs = Vec::with_capacity(256);
    if valid_bytes < size_of::<SystemProcessInformation>() {
        return procs;
    }

    let base_ptr = buf.as_ptr() as *const u8;
    let buf_start = base_ptr as usize;
    let buf_end = buf_start + valid_bytes;
    let mut offset: usize = 0;

    while offset + size_of::<SystemProcessInformation>() <= valid_bytes {
        let entry_ptr = unsafe { base_ptr.add(offset) as *const SystemProcessInformation };
        let entry = unsafe { &*entry_ptr };

        let pid = entry.unique_process_id as u32;
        let ppid = entry.inherited_from_unique_process_id as u32;
        let name = extract_image_name(&entry.image_name, pid, buf_start, buf_end);

        procs.push(ProcInfo {
            pid,
            ppid,
            create_time: entry.create_time,
            name,
        });

        if entry.next_entry_offset == 0 {
            break;
        }
        let next = offset.saturating_add(entry.next_entry_offset as usize);
        if next <= offset || !next.is_multiple_of(8) {
            break;
        }
        offset = next;
    }

    procs
}

fn extract_image_name(us: &UNICODE_STRING, pid: u32, buf_start: usize, buf_end: usize) -> String {
    let byte_len = us.Length as usize;
    if us.Buffer.is_null() || byte_len == 0 || !byte_len.is_multiple_of(2) {
        return if pid == 0 {
            "Idle".to_string()
        } else {
            String::new()
        };
    }

    let ptr = us.Buffer as usize;
    if ptr < buf_start || ptr.saturating_add(byte_len) > buf_end || !ptr.is_multiple_of(2) {
        return String::new();
    }

    let slice = unsafe { std::slice::from_raw_parts(us.Buffer, byte_len / 2) };
    String::from_utf16_lossy(slice)
}

/// Convenience one-shot snapshot helper.
#[allow(dead_code)]
pub fn take_snapshot() -> Result<Vec<ProcInfo>, NTSTATUS> {
    SnapshotReader::new().take()
}

/// Returns true if any process in `procs` matches `cfg.trigger_processes`.
pub fn is_trigger_active(procs: &[ProcInfo], cfg: &Config) -> bool {
    procs.iter().any(|p| {
        cfg.trigger_processes
            .iter()
            .any(|trigger| name_matches(&p.name, trigger))
    })
}

/// Builds the list of target processes: `target_tree_roots` + all BFS descendants + `target_processes`,
/// excluding `self_pid`, PIDs 0 and 4, stale `ppid` links (`child.create_time < parent.create_time`),
/// cycles, and everything matched by `is_protected`.
pub fn collect_targets<'a>(
    procs: &'a [ProcInfo],
    cfg: &Config,
    self_pid: u32,
) -> Vec<&'a ProcInfo> {
    let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
    for (idx, proc_info) in procs.iter().enumerate() {
        if proc_info.pid == 0 || proc_info.pid == 4 || proc_info.pid == proc_info.ppid {
            continue;
        }
        children.entry(proc_info.ppid).or_default().push(idx);
    }

    let mut visited_pids: HashSet<u32> = HashSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut added_pids: HashSet<u32> = HashSet::new();
    let mut targets: Vec<&'a ProcInfo> = Vec::new();

    for (idx, proc_info) in procs.iter().enumerate() {
        if proc_info.pid == 0 || proc_info.pid == 4 || proc_info.pid == self_pid {
            continue;
        }
        if is_protected(&proc_info.name, cfg) {
            continue;
        }
        if cfg
            .target_tree_roots
            .iter()
            .any(|root| name_matches(&proc_info.name, root))
            && visited_pids.insert(proc_info.pid)
        {
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        let proc_info = &procs[idx];
        if added_pids.insert(proc_info.pid) {
            targets.push(proc_info);
        }

        if let Some(child_indices) = children.get(&proc_info.pid) {
            for &child_idx in child_indices {
                let child = &procs[child_idx];
                if child.pid == 0 || child.pid == 4 || child.pid == self_pid {
                    continue;
                }
                if is_protected(&child.name, cfg) {
                    continue;
                }
                // Reject stale PPID links when a dead parent's PID was reused by a newer process.
                if child.create_time < proc_info.create_time {
                    continue;
                }
                if visited_pids.insert(child.pid) {
                    queue.push_back(child_idx);
                }
            }
        }
    }

    for proc_info in procs {
        if proc_info.pid == 0 || proc_info.pid == 4 || proc_info.pid == self_pid {
            continue;
        }
        if is_protected(&proc_info.name, cfg) {
            continue;
        }
        if cfg
            .target_processes
            .iter()
            .any(|target| name_matches(&proc_info.name, target))
            && added_pids.insert(proc_info.pid)
        {
            targets.push(proc_info);
        }
    }

    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_list_case_insensitive_and_extra_only_extends() {
        let mut cfg = Config::default();
        assert!(is_protected("CS2.EXE", &cfg));
        assert!(is_protected("SteamWebHelper.exe", &cfg));
        assert!(is_protected("faceit_ac.exe", &cfg));
        assert!(is_protected("Memory Compression", &cfg));
        assert!(is_protected("explorer.exe", &cfg));
        assert!(!is_protected("Antigravity.exe", &cfg));
        assert!(!is_protected("vmmemWSL", &cfg));

        cfg.extra_protected = vec!["my_app.exe".to_string()];
        assert!(is_protected("MY_APP.EXE", &cfg));
        cfg.trigger_processes = vec!["notepad.exe".to_string()];
        assert!(is_protected("Notepad.exe", &cfg));
        assert!(is_protected("cs2.exe", &cfg));
        assert!(is_protected("svchost.exe", &cfg));
    }

    #[test]
    fn name_matching_handles_exe_and_case() {
        assert!(name_matches("vmmem", "vmmem"));
        assert!(name_matches("Vmmem.EXE", "vmmem"));
        assert!(name_matches("vmmemWSL", "vmmemwsl.exe"));
        assert!(!name_matches("vmmemWSL", "vmmem"));
    }

    #[test]
    fn collect_targets_handles_tree_cycles_stale_ppid_self_pid_and_protected() {
        let cfg = Config {
            extra_protected: vec!["custom_guard.exe".to_string()],
            ..Default::default()
        };

        let self_pid = 500;
        let procs = vec![
            ProcInfo { pid: 0, ppid: 0, create_time: 0, name: "Idle".into() },
            ProcInfo { pid: 4, ppid: 0, create_time: 0, name: "System".into() },
            ProcInfo { pid: 10, ppid: 1, create_time: 100, name: "cs2.exe".into() },
            ProcInfo { pid: 100, ppid: 1, create_time: 200, name: "Antigravity.exe".into() },
            ProcInfo { pid: 101, ppid: 100, create_time: 210, name: "language_server.exe".into() },
            // Cycle: 102 -> 103 -> 102
            ProcInfo { pid: 102, ppid: 101, create_time: 220, name: "worker_a.exe".into() },
            ProcInfo { pid: 103, ppid: 102, create_time: 230, name: "worker_b.exe".into() },
            // Stale PPID: created BEFORE Antigravity.exe (create_time 150 < 200), e.g. reused PPID 100
            ProcInfo { pid: 104, ppid: 100, create_time: 150, name: "Discord.exe".into() },
            // Self PID as child of root must be excluded
            ProcInfo { pid: self_pid, ppid: 100, create_time: 240, name: "cs2-guard.exe".into() },
            // Protected children must be excluded
            ProcInfo { pid: 105, ppid: 100, create_time: 245, name: "conhost.exe".into() },
            ProcInfo { pid: 106, ppid: 100, create_time: 250, name: "custom_guard.exe".into() },
            // Standalone target process (case + .exe variation)
            ProcInfo { pid: 200, ppid: 4, create_time: 50, name: "VmmemWSL.exe".into() },
            // Unrelated process
            ProcInfo { pid: 300, ppid: 1, create_time: 80, name: "chrome.exe".into() },
        ];

        assert!(is_trigger_active(&procs, &cfg));

        let targets = collect_targets(&procs, &cfg, self_pid);
        let pids: Vec<u32> = targets.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![100, 101, 102, 103, 200]);
    }

    #[test]
    fn live_nt_snapshot_contains_current_process() {
        let procs = take_snapshot().expect("NtQuerySystemInformation snapshot failed");
        let self_pid = std::process::id();
        let me = procs.iter().find(|p| p.pid == self_pid).expect("current pid missing");
        assert!(me.create_time > 0);
        assert!(!me.name.is_empty());
    }
}
