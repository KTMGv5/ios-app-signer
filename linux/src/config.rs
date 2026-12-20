use crate::error::Result;
use chrono::Local;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const APP_DIR_NAME: &str = "ios-app-signer";

/// Persistent user configuration stored in `~/.config/ios-app-signer/config.json`.
///
/// Passwords are intentionally never persisted in plain JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub last_cert_path: Option<PathBuf>,
    pub last_key_path: Option<PathBuf>,
    pub last_profile_path: Option<PathBuf>,
    pub ignore_plugins: bool,
    pub skip_get_task_allow: bool,
    pub compression_level: u32,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            last_cert_path: None,
            last_key_path: None,
            last_profile_path: None,
            ignore_plugins: false,
            skip_get_task_allow: false,
            compression_level: 6,
        }
    }
}

impl AppConfig {
    pub fn load() -> Self {
        let path = config_file_path();
        let Ok(contents) = fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str(&contents).unwrap_or_default()
    }

    pub fn save(&self) -> Result<()> {
        let path = config_file_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&path, json)?;
        Ok(())
    }
}

pub fn config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join(APP_DIR_NAME)
}

pub fn config_file_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from(".local/share"))
        .join(APP_DIR_NAME)
}

pub fn certs_dir() -> PathBuf {
    data_dir().join("certs")
}

pub fn profiles_dir() -> PathBuf {
    data_dir().join("profiles")
}

pub fn logs_dir() -> PathBuf {
    dirs::state_dir()
        .map(|d| d.join(APP_DIR_NAME).join("logs"))
        .unwrap_or_else(|| std::env::temp_dir().join(APP_DIR_NAME))
}

/// Ensure standard certificate and provisioning profile directories exist.
pub fn ensure_dirs() -> Result<()> {
    fs::create_dir_all(certs_dir())?;
    fs::create_dir_all(profiles_dir())?;
    Ok(())
}

/// Copy a certificate file (`.p12`, `.pfx`, `.pem`, `.crt`, `.key`) into the user cert store.
pub fn import_cert(source: &Path) -> Result<PathBuf> {
    let dir = certs_dir();
    import_file_into(source, &dir, &["p12", "pfx", "pem", "crt", "cer", "key"])
}

/// Copy a `.mobileprovision` file into the user provisioning profile store.
pub fn import_profile(source: &Path) -> Result<PathBuf> {
    let dir = profiles_dir();
    import_file_into(source, &dir, &["mobileprovision"])
}

fn import_file_into(source: &Path, dest_dir: &Path, allowed_exts: &[&str]) -> Result<PathBuf> {
    if !source.is_file() {
        return Err(crate::error::SignerError::Validation(format!(
            "File not found: {}",
            source.display()
        )));
    }
    let ext = source
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if !allowed_exts.contains(&ext.as_str()) {
        return Err(crate::error::SignerError::Validation(format!(
            "Unsupported extension '.{ext}' for import (expected one of: {})",
            allowed_exts.join(", ")
        )));
    }
    fs::create_dir_all(dest_dir)?;
    let file_name = source
        .file_name()
        .ok_or_else(|| crate::error::SignerError::Validation("Invalid source filename".into()))?;
    let dest = dest_dir.join(file_name);
    if source != dest {
        fs::copy(source, &dest)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(dest)
}

/// List stored certificate files (`.p12`, `.pfx`, `.pem`) in `~/.local/share/ios-app-signer/certs/`.
pub fn list_stored_certs() -> Vec<PathBuf> {
    list_files_with_exts(&certs_dir(), &["p12", "pfx", "pem"])
}

/// List stored provisioning profile paths in `~/.local/share/ios-app-signer/profiles/`.
pub fn list_stored_profile_paths() -> Vec<PathBuf> {
    list_files_with_exts(&profiles_dir(), &["mobileprovision"])
}

fn list_files_with_exts(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .map(|ext| exts.contains(&ext.to_ascii_lowercase().as_str()))
                    .unwrap_or(false)
        })
        .collect();
    paths.sort();
    paths
}

static SESSION_LOG_PATH: OnceLock<PathBuf> = OnceLock::new();
static LOG_MUTEX: Mutex<()> = Mutex::new(());

/// Returns the path to this session's log file.
pub fn session_log_path() -> &'static PathBuf {
    SESSION_LOG_PATH.get_or_init(|| {
        let dir = logs_dir();
        if fs::create_dir_all(&dir).is_ok() {
            let stamp = Local::now().format("%Y%m%d-%H%M%S");
            dir.join(format!("ios-app-signer-{stamp}.log"))
        } else {
            let stamp = Local::now().format("%Y%m%d-%H%M%S");
            std::env::temp_dir().join(format!("ios-app-signer-{stamp}.log"))
        }
    })
}

/// Append a timestamped line to the session log file.
pub fn write_log(message: &str) {
    let _guard = LOG_MUTEX.lock().ok();
    let path = session_log_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
        let _ = writeln!(file, "{ts} {message}");
    }
}
