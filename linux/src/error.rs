use thiserror::Error;

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Code signing error: {0}")]
    ZSign(#[from] zsign_rs::Error),

    #[error("Core signing error: {0}")]
    ZSignCore(#[from] zsign_core::Error),

    #[error("Property list error: {0}")]
    Plist(#[from] plist::Error),

    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("HTTP download error: {0}")]
    Http(String),

    #[error("Provisioning profile error: {0}")]
    Profile(String),

    #[error("Certificate error: {0}")]
    Certificate(String),

    #[error("Unsupported input: {0}")]
    UnsupportedInput(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Verification error: {0}")]
    Verification(String),

    #[error("Archive error: {0}")]
    Archive(String),
}

pub type Result<T> = std::result::Result<T, SignerError>;
