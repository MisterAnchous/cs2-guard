use serde::Deserialize;
use std::path::Path;
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Config {
    pub poll_interval_ms: u64,
    pub active_poll_interval_ms: u64,
    pub trigger_processes: Vec<String>,
    pub target_tree_roots: Vec<String>,
    pub target_processes: Vec<String>,
    pub affinity_cores: Vec<u32>,
    pub cpu_priority: String,
    pub io_priority: String,
    pub extra_protected: Vec<String>,
    pub blackbox: BlackboxConfig,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(default)]
pub struct BlackboxConfig {
    pub enabled: bool,
    pub sample_interval_ms: u64,
    pub cpu_threshold_percent: f64,
    pub disk_threshold_mb_s: f64,
    pub max_file_kb: u64,
    pub keep_files: u32,
    pub ignore: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            poll_interval_ms: 3000,
            active_poll_interval_ms: 2000,
            trigger_processes: vec!["cs2.exe".to_string()],
            target_tree_roots: vec!["Antigravity.exe".to_string()],
            target_processes: vec!["vmmem".to_string(), "vmmemWSL".to_string()],
            affinity_cores: vec![10, 11, 12, 13, 14, 15],
            cpu_priority: "idle".to_string(),
            io_priority: "very_low".to_string(),
            extra_protected: Vec::new(),
            blackbox: BlackboxConfig::default(),
        }
    }
}

impl Default for BlackboxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sample_interval_ms: 5000,
            cpu_threshold_percent: 10.0,
            disk_threshold_mb_s: 30.0,
            max_file_kb: 2048,
            keep_files: 3,
            ignore: Vec::new(),
        }
    }
}

/// Returns the number of logical CPUs reported by Windows.
pub fn logical_cpu_count() -> u32 {
    let mut info: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    unsafe { GetSystemInfo(&mut info) };
    info.dwNumberOfProcessors.max(1)
}

/// Computes an affinity bitmask from core indices, filtering out cores >= `logical_cpus` (and >= 64).
/// Returns `None` if no valid cores remain (meaning affinity should not be modified).
pub fn compute_affinity_mask(cores: &[u32], logical_cpus: u32) -> Option<usize> {
    let max_bits = usize::BITS;
    let limit = logical_cpus.min(max_bits);
    let mut mask: usize = 0;
    for &core in cores {
        if core < limit {
            mask |= 1usize << core;
        }
    }
    if mask == 0 {
        None
    } else {
        Some(mask)
    }
}

impl Config {
    /// Clamps intervals and drops out-of-range core indices against `logical_cpus`.
    pub fn validate(&mut self, logical_cpus: u32) {
        self.poll_interval_ms = self.poll_interval_ms.max(250);
        self.active_poll_interval_ms = self.active_poll_interval_ms.max(250);
        let limit = logical_cpus.min(usize::BITS);
        self.affinity_cores.retain(|&core| core < limit);
    }

    /// Parses JSON and validates against `logical_cpus`.
    pub fn parse_and_validate(json: &str, logical_cpus: u32) -> Result<Self, serde_json::Error> {
        let mut cfg: Config = serde_json::from_str(json)?;
        cfg.validate(logical_cpus);
        Ok(cfg)
    }

    /// Reads and parses `rules.json` from disk, validating against the host's logical CPU count.
    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let cpus = logical_cpu_count();
        Self::parse_and_validate(&content, cpus)
            .map_err(|e| format!("failed to parse {}: {e}", path.display()))
    }

    /// Returns the validated affinity mask for the host's logical CPU count.
    pub fn affinity_mask(&self, logical_cpus: u32) -> Option<usize> {
        compute_affinity_mask(&self.affinity_cores, logical_cpus)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_defaults_from_empty_object() {
        let cfg = Config::parse_and_validate("{}", 16).expect("empty JSON should parse");
        assert_eq!(cfg.poll_interval_ms, 3000);
        assert_eq!(cfg.active_poll_interval_ms, 2000);
        assert_eq!(cfg.trigger_processes, vec!["cs2.exe"]);
        assert_eq!(cfg.target_tree_roots, vec!["Antigravity.exe"]);
        assert_eq!(cfg.target_processes, vec!["vmmem", "vmmemWSL"]);
        assert_eq!(cfg.affinity_cores, vec![10, 11, 12, 13, 14, 15]);
        assert_eq!(cfg.cpu_priority, "idle");
        assert_eq!(cfg.io_priority, "very_low");
        assert!(cfg.extra_protected.is_empty());
        assert!(cfg.blackbox.enabled);
        assert_eq!(cfg.blackbox.sample_interval_ms, 5000);
        assert_eq!(cfg.blackbox.cpu_threshold_percent, 10.0);
        assert_eq!(cfg.blackbox.disk_threshold_mb_s, 30.0);
        assert_eq!(cfg.blackbox.max_file_kb, 2048);
        assert_eq!(cfg.blackbox.keep_files, 3);
        assert!(cfg.blackbox.ignore.is_empty());
    }

    #[test]
    fn parse_partial_json_and_clamp_intervals() {
        let json = r#"{
            "poll_interval_ms": 50,
            "active_poll_interval_ms": 100,
            "affinity_cores": [10, 11, 16, 99],
            "blackbox": { "enabled": false }
        }"#;
        let cfg = Config::parse_and_validate(json, 16).expect("partial JSON should parse");
        assert_eq!(cfg.poll_interval_ms, 250);
        assert_eq!(cfg.active_poll_interval_ms, 250);
        assert_eq!(cfg.affinity_cores, vec![10, 11]);
        assert!(!cfg.blackbox.enabled);
        assert_eq!(cfg.blackbox.sample_interval_ms, 5000);
        assert_eq!(cfg.trigger_processes, vec!["cs2.exe"]);
    }

    #[test]
    fn parse_invalid_json_returns_error() {
        assert!(Config::parse_and_validate("{not valid json", 16).is_err());
        assert!(Config::parse_and_validate(r#"{"poll_interval_ms": "fast"}"#, 16).is_err());
    }

    #[test]
    fn affinity_mask_calculation_and_filtering() {
        let mut cfg = Config::parse_and_validate("{}", 16).unwrap();
        assert_eq!(cfg.affinity_mask(16), Some(0xFC00));

        let mask = compute_affinity_mask(&[10, 11, 12, 13, 14, 15, 16, 20], 16);
        assert_eq!(mask, Some(0xFC00));

        assert_eq!(compute_affinity_mask(&[16, 17], 16), None);
        assert_eq!(compute_affinity_mask(&[], 16), None);

        cfg.affinity_cores = vec![16, 31];
        cfg.validate(16);
        assert!(cfg.affinity_cores.is_empty());
        assert_eq!(cfg.affinity_mask(16), None);
    }
}
