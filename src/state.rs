use crate::logging::Logger;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SavedProcState {
    pub pid: u32,
    #[serde(default)]
    pub create_time: i64,
    pub name: String,
    pub orig_affinity: Option<usize>,
    pub orig_priority_class: Option<u32>,
    pub orig_io_priority: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardState {
    pub active: bool,
    pub throttled: BTreeMap<u32, SavedProcState>,
}

impl GuardState {
    pub fn load(path: &Path, logger: &mut Logger) -> Self {
        if !path.exists() {
            return Self::default();
        }
        match fs::read_to_string(path) {
            Ok(content) => {
                if content.trim().is_empty() {
                    return Self::default();
                }
                match serde_json::from_str::<GuardState>(&content) {
                    Ok(state) => state,
                    Err(e) => {
                        logger.error(&format!("failed to parse {}: {e}", path.display()));
                        Self::default()
                    }
                }
            }
            Err(e) => {
                logger.error(&format!("failed to read {}: {e}", path.display()));
                Self::default()
            }
        }
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize state: {e}"))?;
        let tmp_path = path.with_extension("json.tmp");
        {
            let mut file = File::create(&tmp_path)
                .map_err(|e| format!("failed to create {}: {e}", tmp_path.display()))?;
            file.write_all(json.as_bytes())
                .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
            file.sync_all()
                .map_err(|e| format!("failed to sync {}: {e}", tmp_path.display()))?;
        }
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed to replace {}: {e}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrip_and_atomic_save() {
        let dir = std::env::temp_dir().join(format!("cs2_guard_state_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");
        let mut logger = Logger::new(&dir.join("logs"));

        let mut state = GuardState {
            active: true,
            throttled: BTreeMap::new(),
        };
        state.throttled.insert(
            4242,
            SavedProcState {
                pid: 4242,
                create_time: 133_000_000_000_000_000,
                name: "Antigravity.exe".to_string(),
                orig_affinity: Some(0xFFFF),
                orig_priority_class: Some(32),
                orig_io_priority: Some(2),
            },
        );

        state.save_atomic(&state_path).unwrap();
        assert!(!state_path.with_extension("json.tmp").exists());

        let loaded = GuardState::load(&state_path, &mut logger);
        assert_eq!(loaded, state);

        // Legacy state.json without create_time must still deserialize cleanly.
        let legacy_json = r#"{"active":true,"throttled":{"4242":{"pid":4242,"name":"Antigravity.exe","orig_affinity":65535,"orig_priority_class":32,"orig_io_priority":2}}}"#;
        let legacy: GuardState = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.throttled[&4242].create_time, 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
