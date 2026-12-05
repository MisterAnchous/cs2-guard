use crate::config::Config;
use std::collections::{HashMap, HashSet, VecDeque};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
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

struct SnapshotHandle(HANDLE);

impl Drop for SnapshotHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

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

/// Captures a live Toolhelp process snapshot.
pub fn take_snapshot() -> Result<Vec<ProcInfo>, u32> {
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(unsafe { GetLastError() });
    }
    let _guard = SnapshotHandle(handle);

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(handle, &mut entry) } == 0 {
        return Err(unsafe { GetLastError() });
    }

    let mut procs = Vec::with_capacity(256);
    loop {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        procs.push(ProcInfo {
            pid: entry.th32ProcessID,
            ppid: entry.th32ParentProcessID,
            name,
        });

        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if unsafe { Process32NextW(handle, &mut entry) } == 0 {
            break;
        }
    }

    Ok(procs)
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
/// excluding `self_pid`, PIDs 0 and 4, and everything matched by `is_protected`.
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

        // extra_protected extends protection
        cfg.extra_protected = vec!["my_app.exe".to_string()];
        assert!(is_protected("MY_APP.EXE", &cfg));
        // trigger_processes also implicitly protected
        cfg.trigger_processes = vec!["notepad.exe".to_string()];
        assert!(is_protected("Notepad.exe", &cfg));
        // built-in protected processes remain protected regardless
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
    fn collect_targets_handles_tree_cycles_self_pid_and_protected() {
        let mut cfg = Config::default();
        cfg.extra_protected = vec!["custom_guard.exe".to_string()];

        let self_pid = 500;
        let procs = vec![
            ProcInfo { pid: 0, ppid: 0, name: "Idle".into() },
            ProcInfo { pid: 4, ppid: 0, name: "System".into() },
            ProcInfo { pid: 10, ppid: 1, name: "cs2.exe".into() },
            ProcInfo { pid: 100, ppid: 1, name: "Antigravity.exe".into() },
            ProcInfo { pid: 101, ppid: 100, name: "language_server.exe".into() },
            // Cycle: 102 -> 103 -> 102
            ProcInfo { pid: 102, ppid: 101, name: "worker_a.exe".into() },
            ProcInfo { pid: 103, ppid: 102, name: "worker_b.exe".into() },
            // Self-loop parent
            ProcInfo { pid: 104, ppid: 104, name: "orphan.exe".into() },
            // Self PID as child of root must be excluded
            ProcInfo { pid: self_pid, ppid: 100, name: "cs2-guard.exe".into() },
            // Protected children must be excluded
            ProcInfo { pid: 105, ppid: 100, name: "conhost.exe".into() },
            ProcInfo { pid: 106, ppid: 100, name: "custom_guard.exe".into() },
            // Standalone target process (case + .exe variation)
            ProcInfo { pid: 200, ppid: 4, name: "VmmemWSL.exe".into() },
            // Unrelated process
            ProcInfo { pid: 300, ppid: 1, name: "chrome.exe".into() },
        ];

        assert!(is_trigger_active(&procs, &cfg));

        let targets = collect_targets(&procs, &cfg, self_pid);
        let pids: Vec<u32> = targets.iter().map(|p| p.pid).collect();
        assert_eq!(pids, vec![100, 101, 102, 103, 200]);
    }
}
