use crate::config;
use crate::error::{Result, SignerError};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize)]
pub struct ProvisioningProfile {
    pub filename: PathBuf,
    pub name: String,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub app_id: String,
    pub team_id: String,
    #[serde(skip)]
    pub entitlements: plist::Dictionary,
    #[serde(skip)]
    pub raw_data: Vec<u8>,
}

impl ProvisioningProfile {
    /// Load and parse a `.mobileprovision` file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let data = fs::read(path).map_err(|e| {
            SignerError::Profile(format!(
                "Failed to read provisioning profile '{}': {e}",
                path.display()
            ))
        })?;
        Self::from_bytes(data, path.to_path_buf())
    }

    /// Parse a CMS-wrapped `.mobileprovision` XML plist from raw bytes.
    pub fn from_bytes(raw_data: Vec<u8>, filename: PathBuf) -> Result<Self> {
        let plist_slice = extract_xml_plist(&raw_data)?;
        let value: plist::Value = plist::from_bytes(plist_slice).map_err(|e| {
            SignerError::Profile(format!(
                "Failed to parse plist in '{}': {e}",
                filename.display()
            ))
        })?;
        let dict = value.as_dictionary().ok_or_else(|| {
            SignerError::Profile(format!(
                "Provisioning profile '{}' root is not a dictionary",
                filename.display()
            ))
        })?;

        let name = dict
            .get("Name")
            .and_then(|v| v.as_string())
            .ok_or_else(|| SignerError::Profile("Missing 'Name' in provisioning profile".into()))?
            .to_string();

        let created = dict
            .get("CreationDate")
            .and_then(|v| v.as_date())
            .map(plist_date_to_utc)
            .ok_or_else(|| {
                SignerError::Profile("Missing 'CreationDate' in provisioning profile".into())
            })?;

        let expires = dict
            .get("ExpirationDate")
            .and_then(|v| v.as_date())
            .map(plist_date_to_utc)
            .ok_or_else(|| {
                SignerError::Profile("Missing 'ExpirationDate' in provisioning profile".into())
            })?;

        let entitlements = dict
            .get("Entitlements")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| {
                SignerError::Profile("Missing 'Entitlements' in provisioning profile".into())
            })?;

        let application_identifier = entitlements
            .get("application-identifier")
            .and_then(|v| v.as_string())
            .ok_or_else(|| {
                SignerError::Profile(
                    "Missing 'application-identifier' in profile Entitlements".into(),
                )
            })?;

        let (team_id, app_id) = application_identifier.split_once('.').ok_or_else(|| {
            SignerError::Profile(format!(
                "Invalid 'application-identifier' format: '{application_identifier}'"
            ))
        })?;

        Ok(Self {
            filename,
            name,
            created,
            expires,
            app_id: app_id.to_string(),
            team_id: team_id.to_string(),
            entitlements,
            raw_data,
        })
    }

    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires
    }

    pub fn is_wildcard(&self) -> bool {
        self.app_id.contains('*')
    }

    /// Returns the allowed prefix before the first `*`, if wildcard.
    pub fn wildcard_prefix(&self) -> Option<&str> {
        self.app_id.find('*').map(|idx| &self.app_id[..idx])
    }

    /// Removes `get-task-allow` from the entitlements dictionary. Returns `true` if removed.
    pub fn remove_get_task_allow(&mut self) -> bool {
        self.entitlements.remove("get-task-allow").is_some()
    }

    /// Updates `application-identifier` to `{team_id}.{true_app_id}`.
    pub fn update_true_app_id(&mut self, true_app_id: &str) -> Result<()> {
        if !self.entitlements.contains_key("application-identifier") {
            return Err(SignerError::Profile(
                "Error reading application-identifier from entitlements".into(),
            ));
        }
        let new_identifier = format!("{}.{true_app_id}", self.team_id);
        self.entitlements.insert(
            "application-identifier".to_string(),
            plist::Value::String(new_identifier),
        );
        Ok(())
    }

    /// Serialize the entitlements dictionary as XML plist bytes.
    pub fn entitlements_xml(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        plist::to_writer_xml(
            &mut buf,
            &plist::Value::Dictionary(self.entitlements.clone()),
        )?;
        Ok(buf)
    }
}

/// Scan `~/.local/share/ios-app-signer/profiles/`, parse valid profiles,
/// deduplicate by `(name, app_id)` keeping the newest `created`, and sort
/// by `(name, newest created first)` matching the macOS app.
pub fn discover_profiles() -> Vec<ProvisioningProfile> {
    let mut profiles: Vec<ProvisioningProfile> = config::list_stored_profile_paths()
        .into_iter()
        .filter_map(|path| ProvisioningProfile::from_file(&path).ok())
        .collect();

    profiles.sort_by_key(|a| std::cmp::Reverse(a.created));

    let mut seen = HashSet::new();
    profiles.retain(|p| seen.insert((p.name.clone(), p.app_id.clone())));

    profiles.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| b.created.cmp(&a.created)));
    profiles
}

fn extract_xml_plist(data: &[u8]) -> Result<&[u8]> {
    let start = data
        .windows(6)
        .position(|w| w == b"<?xml ")
        .or_else(|| data.windows(5).position(|w| w == b"<?xml"))
        .ok_or_else(|| {
            SignerError::Profile("Unable to find XML start tag in provisioning profile".into())
        })?;
    let end = data
        .windows(8)
        .rposition(|w| w == b"</plist>")
        .ok_or_else(|| {
            SignerError::Profile(
                "Unable to find closing </plist> tag in provisioning profile".into(),
            )
        })?
        + 8;
    if start >= end {
        return Err(SignerError::Profile(
            "Invalid XML plist boundaries in provisioning profile".into(),
        ));
    }
    Ok(&data[start..end])
}

fn plist_date_to_utc(date: plist::Date) -> DateTime<Utc> {
    let st: SystemTime = date.into();
    st.into()
}
