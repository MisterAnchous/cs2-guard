use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::mem::{align_of, size_of};
use std::path::{Path, PathBuf};
use std::time::Instant;
use windows_sys::Win32::Foundation::{NTSTATUS, SYSTEMTIME, UNICODE_STRING};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_ID_INVALID, TIME_ZONE_INFORMATION};

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC0000004u32 as i32;
const INITIAL_QUERY_BUFFER_BYTES: usize = 512 * 1024;
const MAX_QUERY_BUFFER_BYTES: usize = 256 * 1024 * 1024;
const MAX_QUERY_RETRIES: usize = 16;

const TIME_ZONE_ID_STANDARD: u32 = 1;
const TIME_ZONE_ID_DAYLIGHT: u32 = 2;

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut core::ffi::c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
}

/// Windows x64 layout of `SYSTEM_PROCESS_INFORMATION` returned by
/// `NtQuerySystemInformation(SystemProcessInformation = 5)`.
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
    // Windows `ReadTransferCount + WriteTransferCount` accounts for all process I/O (disk, network, devices).
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[derive(Clone, Copy, Debug)]
struct ProcCounter {
    cpu_100ns: u64,
    io_bytes: u64,
}

#[derive(Clone, Debug)]
struct SampledProc {
    pid: u32,
    create_time: i64,
    name: String,
    counters: ProcCounter,
}

struct Snapshot {
    captured_at: Instant,
    procs: HashMap<(u32, i64), ProcCounter>,
}

#[derive(Serialize)]
struct BlackboxEntry<'a> {
    ts: &'a str,
    pid: u32,
    name: &'a str,
    cpu_pct: f64,
    disk_mb_s: f64,
    reason: &'a str,
}

/// Monitors per-process CPU and disk I/O spikes using `NtQuerySystemInformation`
/// and writes matching events to `blackbox.jsonl` with file rotation.
pub struct Blackbox {
    log_dir: PathBuf,
    num_logical_cpus: u32,
    query_buf: Vec<u64>,
    prev: Option<Snapshot>,
}

impl Blackbox {
    /// Creates a new `Blackbox` logger writing into `log_dir/blackbox.jsonl`.
    pub fn new(log_dir: PathBuf) -> Self {
        Self {
            log_dir,
            num_logical_cpus: crate::config::logical_cpu_count(),
            query_buf: vec![0u64; INITIAL_QUERY_BUFFER_BYTES.div_ceil(size_of::<u64>())],
            prev: None,
        }
    }

    /// Clears the stored baseline snapshot so the next sample establishes a fresh baseline.
    pub fn reset(&mut self) {
        self.prev = None;
    }

    /// Queries all running processes, computes deltas against the previous sample,
    /// and logs any non-excluded process exceeding CPU or disk thresholds.
    pub fn sample(
        &mut self,
        cfg: &crate::config::BlackboxConfig,
        exclude_pids: &HashSet<u32>,
        exclude_names: &[String],
    ) {
        if !cfg.enabled {
            return;
        }

        let now = Instant::now();
        let Some(current) = query_processes(&mut self.query_buf) else {
            return;
        };

        let mut next_map = HashMap::with_capacity(current.len());
        for proc_info in &current {
            next_map.insert((proc_info.pid, proc_info.create_time), proc_info.counters);
        }

        let Some(prev) = self.prev.as_ref() else {
            self.prev = Some(Snapshot {
                captured_at: now,
                procs: next_map,
            });
            return;
        };

        let delta_wall_ns = now.duration_since(prev.captured_at).as_nanos();
        if delta_wall_ns == 0 {
            self.prev = Some(Snapshot {
                captured_at: now,
                procs: next_map,
            });
            return;
        }
        let delta_wall_100ns = delta_wall_ns as f64 / 100.0;

        let mut lines: Vec<String> = Vec::new();
        let mut ts_cached: Option<String> = None;

        for proc_info in &current {
            if is_excluded(proc_info.pid, &proc_info.name, exclude_pids, exclude_names, &cfg.ignore) {
                continue;
            }

            let Some(prev_counters) = prev.procs.get(&(proc_info.pid, proc_info.create_time)) else {
                continue;
            };

            let delta_cpu_100ns = proc_info.counters.cpu_100ns.saturating_sub(prev_counters.cpu_100ns);
            let delta_io_bytes = proc_info.counters.io_bytes.saturating_sub(prev_counters.io_bytes);

            let (cpu_pct, disk_mb_s) = compute_metrics(
                delta_cpu_100ns,
                delta_io_bytes,
                delta_wall_100ns,
                self.num_logical_cpus,
            );

            let Some(reason) = spike_reason(
                cpu_pct,
                disk_mb_s,
                cfg.cpu_threshold_percent,
                cfg.disk_threshold_mb_s,
            ) else {
                continue;
            };

            let ts = ts_cached.get_or_insert_with(current_local_iso8601);
            if let Some(line) = format_entry_json(ts, proc_info.pid, &proc_info.name, cpu_pct, disk_mb_s, reason) {
                lines.push(line);
            }
        }

        self.prev = Some(Snapshot {
            captured_at: now,
            procs: next_map,
        });

        if !lines.is_empty() {
            let _ = write_lines_with_rotation(&self.log_dir, &lines, cfg.max_file_kb, cfg.keep_files);
        }
    }
}

fn query_processes(buf: &mut Vec<u64>) -> Option<Vec<SampledProc>> {
    if buf.is_empty() {
        buf.resize(INITIAL_QUERY_BUFFER_BYTES.div_ceil(size_of::<u64>()), 0);
    }

    let mut valid_bytes = 0usize;
    for _ in 0..MAX_QUERY_RETRIES {
        let byte_len = buf.len() * size_of::<u64>();
        let Ok(byte_len_u32) = u32::try_from(byte_len) else {
            return None;
        };
        let mut return_length: u32 = 0;

        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                byte_len_u32,
                &mut return_length,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            let needed = (return_length as usize)
                .saturating_add(65536)
                .max(byte_len.saturating_mul(2))
                .min(MAX_QUERY_BUFFER_BYTES);
            if needed <= byte_len {
                return None;
            }
            buf.resize(needed.div_ceil(size_of::<u64>()), 0);
            continue;
        }

        if status < 0 {
            return None;
        }

        valid_bytes = if return_length > 0 && (return_length as usize) <= byte_len {
            return_length as usize
        } else {
            byte_len
        };
        break;
    }

    if valid_bytes < size_of::<SystemProcessInformation>() {
        return None;
    }

    let base_ptr = buf.as_ptr() as *const u8;
    let base_addr = base_ptr as usize;
    let end_addr = base_addr.checked_add(valid_bytes)?;
    let mut result = Vec::with_capacity(256);
    let mut offset = 0usize;

    loop {
        if offset.saturating_add(size_of::<SystemProcessInformation>()) > valid_bytes {
            break;
        }

        let entry = unsafe {
            std::ptr::read_unaligned(base_ptr.add(offset) as *const SystemProcessInformation)
        };

        let pid = u32::try_from(entry.unique_process_id).unwrap_or(0);
        let name = extract_image_name(&entry.image_name, base_addr, end_addr);
        let cpu_100ns = (entry.kernel_time.max(0) as u64).saturating_add(entry.user_time.max(0) as u64);
        let io_bytes = entry.read_transfer_count.saturating_add(entry.write_transfer_count);

        result.push(SampledProc {
            pid,
            create_time: entry.create_time,
            name,
            counters: ProcCounter { cpu_100ns, io_bytes },
        });

        if entry.next_entry_offset == 0 {
            break;
        }
        let next = offset.checked_add(entry.next_entry_offset as usize)?;
        if next <= offset {
            break;
        }
        offset = next;
    }

    Some(result)
}

fn extract_image_name(us: &UNICODE_STRING, base_addr: usize, end_addr: usize) -> String {
    if us.Length == 0 || us.Buffer.is_null() {
        return String::new();
    }
    let byte_len = us.Length as usize;
    if !byte_len.is_multiple_of(2) {
        return String::new();
    }
    let ptr_addr = us.Buffer as usize;
    if ptr_addr < base_addr || !ptr_addr.is_multiple_of(align_of::<u16>()) {
        return String::new();
    }
    let Some(str_end) = ptr_addr.checked_add(byte_len) else {
        return String::new();
    };
    if str_end > end_addr {
        return String::new();
    }

    let utf16_slice = unsafe { std::slice::from_raw_parts(us.Buffer, byte_len / 2) };
    String::from_utf16_lossy(utf16_slice)
}

fn is_excluded(
    pid: u32,
    name: &str,
    exclude_pids: &HashSet<u32>,
    exclude_names: &[String],
    ignore_names: &[String],
) -> bool {
    if pid == 0 || exclude_pids.contains(&pid) {
        return true;
    }
    exclude_names
        .iter()
        .any(|n| crate::snapshot::name_matches(name, n))
        || ignore_names
            .iter()
            .any(|n| crate::snapshot::name_matches(name, n))
}

fn compute_metrics(
    delta_cpu_100ns: u64,
    delta_io_bytes: u64,
    delta_wall_100ns: f64,
    num_logical_cpus: u32,
) -> (f64, f64) {
    if delta_wall_100ns <= 0.0 || num_logical_cpus == 0 {
        return (0.0, 0.0);
    }
    let cpu_pct =
        (delta_cpu_100ns as f64) / (delta_wall_100ns * f64::from(num_logical_cpus)) * 100.0;
    let delta_sec = delta_wall_100ns / 10_000_000.0;
    let disk_mb_s = (delta_io_bytes as f64) / delta_sec / 1_048_576.0;
    (cpu_pct, disk_mb_s)
}

fn spike_reason(
    cpu_pct: f64,
    disk_mb_s: f64,
    cpu_threshold_percent: f64,
    disk_threshold_mb_s: f64,
) -> Option<&'static str> {
    let cpu_hit = cpu_pct >= cpu_threshold_percent;
    let disk_hit = disk_mb_s >= disk_threshold_mb_s;
    match (cpu_hit, disk_hit) {
        (true, true) => Some("cpu+disk"),
        (true, false) => Some("cpu"),
        (false, true) => Some("disk"),
        (false, false) => None,
    }
}

fn round1(value: f64) -> f64 {
    if !value.is_finite() {
        return 0.0;
    }
    let rounded = (value * 10.0).round() / 10.0;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

fn format_entry_json(
    ts: &str,
    pid: u32,
    name: &str,
    cpu_pct: f64,
    disk_mb_s: f64,
    reason: &str,
) -> Option<String> {
    let entry = BlackboxEntry {
        ts,
        pid,
        name,
        cpu_pct: round1(cpu_pct),
        disk_mb_s: round1(disk_mb_s),
        reason,
    };
    serde_json::to_string(&entry).ok()
}

fn current_local_iso8601() -> String {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut tzi: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };
    let tz_id = unsafe { GetTimeZoneInformation(&mut tzi) };
    format_timestamp_parts(&st, tz_id, &tzi)
}

fn format_timestamp_parts(st: &SYSTEMTIME, tz_id: u32, tzi: &TIME_ZONE_INFORMATION) -> String {
    // Windows defines Bias such that UTC = local + bias, so ISO-8601 offset is -(Bias + sub_bias).
    let total_bias_min: i32 = if tz_id == TIME_ZONE_ID_INVALID {
        0
    } else {
        let sub_bias = match tz_id {
            TIME_ZONE_ID_STANDARD => tzi.StandardBias,
            TIME_ZONE_ID_DAYLIGHT => tzi.DaylightBias,
            _ => 0,
        };
        tzi.Bias.saturating_add(sub_bias)
    };
    let offset_min = total_bias_min.saturating_neg();
    let sign = if offset_min >= 0 { '+' } else { '-' };
    let abs_min = offset_min.unsigned_abs();
    let off_hours = abs_min / 60;
    let off_mins = abs_min % 60;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}{}{:02}:{:02}",
        st.wYear,
        st.wMonth,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond,
        st.wMilliseconds,
        sign,
        off_hours,
        off_mins
    )
}

fn log_file_path(log_dir: &Path, index: u32) -> PathBuf {
    if index == 0 {
        log_dir.join("blackbox.jsonl")
    } else {
        log_dir.join(format!("blackbox.{index}.jsonl"))
    }
}

fn rotate_if_needed(log_dir: &Path, max_file_kb: u64, keep_files: u32) -> std::io::Result<()> {
    let current_path = log_file_path(log_dir, 0);
    let max_bytes = max_file_kb.saturating_mul(1024);

    let meta = match fs::metadata(&current_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    if meta.len() <= max_bytes {
        return Ok(());
    }

    if keep_files <= 1 {
        let _ = fs::remove_file(&current_path);
        return Ok(());
    }

    let oldest = keep_files - 1;
    let _ = fs::remove_file(log_file_path(log_dir, oldest));

    if oldest >= 2 {
        for n in (1..oldest).rev() {
            let src = log_file_path(log_dir, n);
            if src.exists() {
                let dst = log_file_path(log_dir, n + 1);
                fs::rename(src, dst)?;
            }
        }
    }

    fs::rename(&current_path, log_file_path(log_dir, 1))?;
    Ok(())
}

fn write_lines_with_rotation(
    log_dir: &Path,
    lines: &[String],
    max_file_kb: u64,
    keep_files: u32,
) -> std::io::Result<()> {
    fs::create_dir_all(log_dir)?;
    rotate_if_needed(log_dir, max_file_kb, keep_files)?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file_path(log_dir, 0))?;

    for line in lines {
        writeln!(file, "{line}")?;
    }
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessIoCounters, GetProcessTimes, IO_COUNTERS,
    };

    #[test]
    fn verify_system_process_information_layout_x64() {
        assert_eq!(size_of::<SystemProcessInformation>(), 256);
        assert_eq!(offset_of!(SystemProcessInformation, next_entry_offset), 0x00);
        assert_eq!(offset_of!(SystemProcessInformation, create_time), 0x20);
        assert_eq!(offset_of!(SystemProcessInformation, user_time), 0x28);
        assert_eq!(offset_of!(SystemProcessInformation, kernel_time), 0x30);
        assert_eq!(offset_of!(SystemProcessInformation, image_name), 0x38);
        assert_eq!(offset_of!(SystemProcessInformation, unique_process_id), 0x50);
        assert_eq!(offset_of!(SystemProcessInformation, read_transfer_count), 0xE8);
        assert_eq!(offset_of!(SystemProcessInformation, write_transfer_count), 0xF0);
    }

    #[test]
    fn live_nt_query_matches_current_process() {
        let mut buf = vec![0u64; 64 * 1024];
        let procs = query_processes(&mut buf).expect("NtQuerySystemInformation should succeed");
        let self_pid = std::process::id();
        let self_proc = procs
            .iter()
            .find(|p| p.pid == self_pid)
            .expect("current process must be present in snapshot");

        assert!(!self_proc.name.is_empty());

        let mut create_ft: FILETIME = unsafe { std::mem::zeroed() };
        let mut exit_ft: FILETIME = unsafe { std::mem::zeroed() };
        let mut kernel_ft: FILETIME = unsafe { std::mem::zeroed() };
        let mut user_ft: FILETIME = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut create_ft,
                &mut exit_ft,
                &mut kernel_ft,
                &mut user_ft,
            )
        };
        assert_ne!(ok, 0);

        let expected_create =
            (((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64)) as i64;
        assert_eq!(self_proc.create_time, expected_create);

        let mut io_before: IO_COUNTERS = unsafe { std::mem::zeroed() };
        let io_ok = unsafe { GetProcessIoCounters(GetCurrentProcess(), &mut io_before) };
        assert_ne!(io_ok, 0);
        let total_io_win32 = io_before
            .ReadTransferCount
            .saturating_add(io_before.WriteTransferCount);
        assert!(self_proc.counters.io_bytes <= total_io_win32 + 1024 * 1024);

        let kernel_after =
            ((kernel_ft.dwHighDateTime as u64) << 32) | (kernel_ft.dwLowDateTime as u64);
        let user_after =
            ((user_ft.dwHighDateTime as u64) << 32) | (user_ft.dwLowDateTime as u64);
        assert!(self_proc.counters.cpu_100ns <= kernel_after.saturating_add(user_after));
    }

    #[test]
    fn first_sample_and_reset_do_not_emit_false_spikes() {
        let temp_dir = std::env::temp_dir().join(format!(
            "cs2_guard_blackbox_lifecycle_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).unwrap();

        let mut bb = Blackbox::new(temp_dir.clone());
        let cfg = crate::config::BlackboxConfig {
            enabled: true,
            sample_interval_ms: 5000,
            cpu_threshold_percent: 0.0,
            disk_threshold_mb_s: 0.0,
            max_file_kb: 2048,
            keep_files: 3,
            ignore: Vec::new(),
        };
        let exclude_pids = HashSet::new();

        bb.sample(&cfg, &exclude_pids, &[]);
        assert!(!log_file_path(&temp_dir, 0).exists());
        assert!(bb.prev.is_some());

        bb.reset();
        assert!(bb.prev.is_none());
        bb.sample(&cfg, &exclude_pids, &[]);
        assert!(!log_file_path(&temp_dir, 0).exists());

        std::thread::sleep(std::time::Duration::from_millis(20));
        bb.sample(&cfg, &exclude_pids, &[]);
        let content = fs::read_to_string(log_file_path(&temp_dir, 0))
            .expect("second sample with 0.0 thresholds should write blackbox.jsonl");
        assert!(!content.trim().is_empty());
        for line in content.lines() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(v.get("ts").and_then(|x| x.as_str()).is_some());
            assert!(v.get("pid").and_then(|x| x.as_u64()).is_some());
            assert!(v.get("name").and_then(|x| x.as_str()).is_some());
            assert!(v.get("cpu_pct").and_then(|x| x.as_f64()).is_some());
            assert!(v.get("disk_mb_s").and_then(|x| x.as_f64()).is_some());
            assert!(v.get("reason").and_then(|x| x.as_str()).is_some());
        }

        fs::remove_dir_all(&temp_dir).unwrap();
    }

    #[test]
    fn compute_cpu_and_disk_metrics_from_synthetic_deltas() {
        // 5 seconds on 16-thread CPU, 1 thread fully saturated => 6.25% machine CPU.
        // 25 MiB transferred over 5 seconds => 5.0 MB/s.
        let delta_wall_100ns = 50_000_000.0;
        let delta_cpu_100ns = 50_000_000;
        let delta_io_bytes = 25 * 1_048_576;

        let (cpu_pct, disk_mb_s) = compute_metrics(delta_cpu_100ns, delta_io_bytes, delta_wall_100ns, 16);
        assert!((cpu_pct - 6.25).abs() < 1e-6);
        assert!((disk_mb_s - 5.0).abs() < 1e-6);

        assert_eq!(spike_reason(cpu_pct, disk_mb_s, 10.0, 30.0), None);
        assert_eq!(spike_reason(12.3, 5.0, 10.0, 30.0), Some("cpu"));
        assert_eq!(spike_reason(6.25, 45.6, 10.0, 30.0), Some("disk"));
        assert_eq!(spike_reason(12.3, 45.6, 10.0, 30.0), Some("cpu+disk"));
    }

    #[test]
    fn json_line_format_and_timestamp_offsets() {
        let st = SYSTEMTIME {
            wYear: 2026,
            wMonth: 12,
            wDay: 5,
            wDayOfWeek: 6,
            wHour: 14,
            wMinute: 30,
            wSecond: 1,
            wMilliseconds: 123,
        };
        let tzi = TIME_ZONE_INFORMATION {
            Bias: -180,
            StandardBias: 0,
            DaylightBias: -60,
            ..Default::default()
        };

        let ts_std = format_timestamp_parts(&st, TIME_ZONE_ID_STANDARD, &tzi);
        assert_eq!(ts_std, "2026-12-05T14:30:01.123+03:00");

        let tzi_est = TIME_ZONE_INFORMATION {
            Bias: 300,
            DaylightBias: -60,
            ..Default::default()
        };
        let ts_edt = format_timestamp_parts(&st, TIME_ZONE_ID_DAYLIGHT, &tzi_est);
        assert_eq!(ts_edt, "2026-12-05T14:30:01.123-04:00");

        let line = format_entry_json(&ts_std, 1234, "foo.exe", 12.34, 45.56, "cpu+disk")
            .expect("json serialization should succeed");
        assert_eq!(
            line,
            r#"{"ts":"2026-12-05T14:30:01.123+03:00","pid":1234,"name":"foo.exe","cpu_pct":12.3,"disk_mb_s":45.6,"reason":"cpu+disk"}"#
        );
    }

    #[test]
    fn exclusion_filters_pid_zero_pids_and_case_insensitive_names() {
        let mut exclude_pids = HashSet::new();
        exclude_pids.insert(42);
        let exclude_names = vec!["CS2".to_string()];
        let ignore_names = vec!["searchindexer.exe".to_string(), "vmmem".to_string()];

        assert!(is_excluded(0, "System Idle Process", &exclude_pids, &exclude_names, &ignore_names));
        assert!(is_excluded(42, "anything.exe", &exclude_pids, &exclude_names, &ignore_names));
        assert!(is_excluded(100, "cs2.exe", &exclude_pids, &exclude_names, &ignore_names));
        assert!(is_excluded(101, "SearchIndexer", &exclude_pids, &exclude_names, &ignore_names));
        assert!(is_excluded(102, "VMMEM.EXE", &exclude_pids, &exclude_names, &ignore_names));
        assert!(!is_excluded(103, "chrome.exe", &exclude_pids, &exclude_names, &ignore_names));
    }

    #[test]
    fn file_rotation_keeps_expected_generations_and_cleans_up() {
        let temp_dir = std::env::temp_dir().join(format!(
            "cs2_guard_blackbox_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).unwrap();

        let payload = "x".repeat(1200);
        // max_file_kb = 1 (1024 bytes), keep_files = 3 => blackbox.jsonl, .1.jsonl, .2.jsonl
        for i in 0..4 {
            let line = format!(r#"{{"n":{i},"pad":"{payload}"}}"#);
            write_lines_with_rotation(&temp_dir, &[line], 1, 3).unwrap();
        }

        let f0 = fs::read_to_string(log_file_path(&temp_dir, 0)).unwrap();
        let f1 = fs::read_to_string(log_file_path(&temp_dir, 1)).unwrap();
        let f2 = fs::read_to_string(log_file_path(&temp_dir, 2)).unwrap();
        assert!(f0.contains(r#""n":3"#));
        assert!(f1.contains(r#""n":2"#));
        assert!(f2.contains(r#""n":1"#));
        assert!(!log_file_path(&temp_dir, 3).exists());

        // keep_files = 1 => recreates blackbox.jsonl without .1.jsonl
        let keep1_dir = temp_dir.join("keep1");
        write_lines_with_rotation(&keep1_dir, &[format!(r#"{{"n":0,"pad":"{payload}"}}"#)], 1, 1)
            .unwrap();
        write_lines_with_rotation(&keep1_dir, &[r#"{"n":1}"#.to_string()], 1, 1).unwrap();
        let k0 = fs::read_to_string(log_file_path(&keep1_dir, 0)).unwrap();
        assert!(k0.contains(r#""n":1"#));
        assert!(!k0.contains(r#""n":0"#));
        assert!(!log_file_path(&keep1_dir, 1).exists());

        fs::remove_dir_all(&temp_dir).unwrap();
    }
}
