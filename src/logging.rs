use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

const TIME_ZONE_ID_STANDARD: u32 = 1;
const TIME_ZONE_ID_DAYLIGHT: u32 = 2;

const MAX_LOG_BYTES: u64 = 1_048_576; // 1 MiB

pub struct Logger {
    log_path: PathBuf,
    backup_path: PathBuf,
    logged_error_pids: HashSet<u32>,
}

impl Logger {
    pub fn new(logs_dir: &Path) -> Self {
        let _ = fs::create_dir_all(logs_dir);
        Self {
            log_path: logs_dir.join("guard.log"),
            backup_path: logs_dir.join("guard.1.log"),
            logged_error_pids: HashSet::new(),
        }
    }

    pub fn info(&mut self, msg: &str) {
        self.write_line("INFO", msg);
    }

    pub fn warn(&mut self, msg: &str) {
        self.write_line("WARN", msg);
    }

    pub fn error(&mut self, msg: &str) {
        self.write_line("ERROR", msg);
    }

    /// Logs an error associated with `pid` at most once until `clear_pid_errors` is called.
    pub fn error_once_for_pid(&mut self, pid: u32, msg: &str) {
        if self.logged_error_pids.insert(pid) {
            self.write_line("ERROR", msg);
        }
    }

    pub fn has_logged_pid(&self, pid: u32) -> bool {
        self.logged_error_pids.contains(&pid)
    }

    pub fn clear_pid_errors(&mut self) {
        self.logged_error_pids.clear();
    }

    pub fn retain_pid_errors<F>(&mut self, mut keep: F)
    where
        F: FnMut(u32) -> bool,
    {
        self.logged_error_pids.retain(|&pid| keep(pid));
    }

    fn write_line(&self, level: &str, msg: &str) {
        rotate_if_needed(&self.log_path, &self.backup_path, MAX_LOG_BYTES);
        if let Some(parent) = self.log_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            let ts = format_local_timestamp();
            let _ = writeln!(file, "{ts} [{level}] {msg}");
        }
    }
}

fn rotate_if_needed(log_path: &Path, backup_path: &Path, max_bytes: u64) {
    if let Ok(meta) = fs::metadata(log_path) {
        if meta.len() > max_bytes {
            let _ = fs::remove_file(backup_path);
            let _ = fs::rename(log_path, backup_path);
        }
    }
}

/// Formats current local wall-clock time as ISO-8601 with millisecond precision and UTC offset.
pub fn format_local_timestamp() -> String {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };

    let mut tzi: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    let tz_id = unsafe { GetTimeZoneInformation(&mut tzi) };

    let bias_minutes = match tz_id {
        TIME_ZONE_ID_DAYLIGHT => tzi.Bias + tzi.DaylightBias,
        TIME_ZONE_ID_STANDARD => tzi.Bias + tzi.StandardBias,
        0 => tzi.Bias,
        _ => 0,
    };
    let offset_minutes = -bias_minutes;
    let sign = if offset_minutes >= 0 { '+' } else { '-' };
    let abs_mins = offset_minutes.abs();
    let off_h = abs_mins / 60;
    let off_m = abs_mins % 60;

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
        off_h,
        off_m
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_has_iso_layout() {
        let ts = format_local_timestamp();
        assert!(ts.len() >= 24, "unexpected timestamp: {ts}");
        assert_eq!(&ts[10..11], "T");
        assert!(ts.contains('+') || ts.contains('-'));
    }

    #[test]
    fn rotation_moves_oversized_log_to_backup() {
        let dir = std::env::temp_dir().join(format!("cs2_guard_log_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("guard.log");
        let backup_path = dir.join("guard.1.log");

        fs::write(&log_path, vec![b'x'; 200]).unwrap();
        rotate_if_needed(&log_path, &backup_path, 100);

        assert!(!log_path.exists());
        assert!(backup_path.exists());
        assert_eq!(fs::metadata(&backup_path).unwrap().len(), 200);

        let _ = fs::remove_dir_all(&dir);
    }
}
