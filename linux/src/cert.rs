use crate::error::{Result, SignerError};
use chrono::{DateTime, Utc};
use const_oid::db::rfc4519::{COMMON_NAME, ORGANIZATIONAL_UNIT_NAME};
use const_oid::ObjectIdentifier;
use der::asn1::{PrintableStringRef, Utf8StringRef};
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use x509_cert::name::Name;
use zsign_rs::SigningCredentials;

#[derive(Debug, Clone)]
pub enum CertificateSource {
    Pkcs12 {
        path: PathBuf,
        password: String,
    },
    Pem {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    AdHoc,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateInfo {
    pub common_name: Option<String>,
    pub team_id: Option<String>,
    pub issuer_cn: Option<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub is_expired: bool,
    pub source_path: Option<PathBuf>,
}

/// Load signing credentials from the configured source.
/// Returns `Ok(None)` for `CertificateSource::AdHoc`.
pub fn load_credentials(source: &CertificateSource) -> Result<Option<SigningCredentials>> {
    match source {
        CertificateSource::Pkcs12 { path, password } => {
            if !path.is_file() {
                return Err(SignerError::Certificate(format!(
                    "PKCS#12 certificate file not found: {}",
                    path.display()
                )));
            }
            let data = fs::read(path)?;
            let creds = SigningCredentials::from_p12(&data, password).map_err(|e| {
                SignerError::Certificate(format!(
                    "Failed to load PKCS#12 '{}': {e}",
                    path.display()
                ))
            })?;
            Ok(Some(creds))
        }
        CertificateSource::Pem {
            cert_path,
            key_path,
        } => {
            if !cert_path.is_file() {
                return Err(SignerError::Certificate(format!(
                    "PEM certificate file not found: {}",
                    cert_path.display()
                )));
            }
            if !key_path.is_file() {
                return Err(SignerError::Certificate(format!(
                    "PEM private key file not found: {}",
                    key_path.display()
                )));
            }
            let cert_pem = fs::read(cert_path)?;
            let key_pem = fs::read(key_path)?;
            let creds = SigningCredentials::from_pem(&cert_pem, &key_pem, None).map_err(|e| {
                SignerError::Certificate(format!("Failed to load PEM credentials: {e}"))
            })?;
            Ok(Some(creds))
        }
        CertificateSource::AdHoc => Ok(None),
    }
}

/// Extract displayable metadata from loaded signing credentials.
pub fn inspect_certificate(
    creds: &SigningCredentials,
    source_path: Option<PathBuf>,
) -> CertificateInfo {
    let tbs = &creds.certificate.tbs_certificate;
    let common_name = extract_name_attr(&tbs.subject, COMMON_NAME);
    let team_id = creds
        .team_id
        .clone()
        .or_else(|| extract_name_attr(&tbs.subject, ORGANIZATIONAL_UNIT_NAME));
    let issuer_cn = extract_name_attr(&tbs.issuer, COMMON_NAME);
    let not_before: DateTime<Utc> = tbs.validity.not_before.to_system_time().into();
    let not_after: DateTime<Utc> = tbs.validity.not_after.to_system_time().into();
    let is_expired = Utc::now() > not_after;

    CertificateInfo {
        common_name,
        team_id,
        issuer_cn,
        not_before,
        not_after,
        is_expired,
        source_path,
    }
}

fn extract_name_attr(name: &Name, oid: ObjectIdentifier) -> Option<String> {
    for rdn in name.0.iter() {
        for atav in rdn.0.iter() {
            if atav.oid == oid {
                if let Ok(s) = Utf8StringRef::try_from(&atav.value) {
                    return Some(s.as_str().to_string());
                }
                if let Ok(s) = PrintableStringRef::try_from(&atav.value) {
                    return Some(s.as_str().to_string());
                }
            }
        }
    }
    None
}
