use clap::{Parser, Subcommand};
use ios_app_signer::archive::extract_zip_to;
use ios_app_signer::cert::{inspect_certificate, load_credentials, CertificateSource};
use ios_app_signer::config;
use ios_app_signer::error::{Result, SignerError};
use ios_app_signer::plist_util;
use ios_app_signer::profile::{discover_profiles, ProvisioningProfile};
use ios_app_signer::signer::{sign_app, verify_path, ProgressEvent, SigningOptions};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

#[derive(Parser, Debug)]
#[command(
    name = "ios-app-signer",
    version,
    about = "Sign iOS apps (.ipa, .deb, .app, .appex, .xcarchive) on Linux Mint"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(clap::Args, Debug)]
pub struct SignArgs {
    /// Input file path or HTTP/HTTPS URL
    pub input: String,

    /// Output path (.ipa, .app, or .appex)
    #[arg(short, long)]
    pub output: PathBuf,

    /// Path to PKCS#12 (.p12/.pfx) signing identity
    #[arg(long)]
    pub p12: Option<PathBuf>,

    /// Password for the PKCS#12 file (or set IOS_APP_SIGNER_PASSWORD)
    #[arg(short = 'p', long)]
    pub password: Option<String>,

    /// Path to PEM certificate file
    #[arg(long)]
    pub cert: Option<PathBuf>,

    /// Path to unencrypted PEM private key file
    #[arg(long)]
    pub key: Option<PathBuf>,

    /// Sign ad-hoc without a certificate identity
    #[arg(short = 'a', long)]
    pub adhoc: bool,

    /// Path to .mobileprovision file (omit to re-sign using embedded profile)
    #[arg(short = 'm', long)]
    pub profile: Option<PathBuf>,

    /// Override CFBundleIdentifier (Application ID)
    #[arg(short = 'b', long)]
    pub bundle_id: Option<String>,

    /// Override CFBundleDisplayName
    #[arg(short = 'n', long)]
    pub display_name: Option<String>,

    /// Override CFBundleShortVersionString
    #[arg(long)]
    pub short_version: Option<String>,

    /// Override CFBundleVersion
    #[arg(long)]
    pub version_code: Option<String>,

    /// Custom entitlements XML plist override
    #[arg(short = 'e', long)]
    pub entitlements: Option<PathBuf>,

    /// Skip updating Bundle IDs inside PlugIns/
    #[arg(long)]
    pub ignore_plugins: bool,

    /// Remove get-task-allow from entitlements before signing
    #[arg(long)]
    pub no_get_task_allow: bool,

    /// ZIP compression level for output IPA (0-9)
    #[arg(short = 'z', long, default_value_t = 6, value_parser = clap::value_parser!(u32).range(0..=9))]
    pub compression: u32,

    /// Emit only SHA-256 CodeDirectory (skip legacy SHA-1 slot)
    #[arg(long)]
    pub sha256_only: bool,

    /// Allow signing with an expired certificate or provisioning profile
    #[arg(long)]
    pub allow_expired: bool,

    /// Print machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Launch the GTK 4 desktop GUI (default when run with no arguments)
    Gui {
        /// Optional input file (.ipa, .deb, .app, .appex, .xcarchive, .mobileprovision, .p12)
        file: Option<PathBuf>,
    },

    /// Sign an iOS app package (.ipa, .deb, .app, .appex, .xcarchive, or HTTP/HTTPS URL)
    Sign(Box<SignArgs>),

    /// Inspect a .mobileprovision, .p12/.pfx, .ipa, or .app bundle
    Inspect {
        /// File or bundle path to inspect
        file: PathBuf,

        /// Password for PKCS#12 file (or set IOS_APP_SIGNER_PASSWORD)
        #[arg(short = 'p', long)]
        password: Option<String>,

        /// Print machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Verify embedded code signature on an .ipa, .app, .appex, or Mach-O binary
    Verify {
        /// Target file or bundle to verify
        file: PathBuf,

        /// Print machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Manage stored provisioning profiles
    Profiles {
        #[command(subcommand)]
        action: StoreAction,
    },

    /// Manage stored signing certificates
    Certs {
        #[command(subcommand)]
        action: StoreAction,
    },
}

#[derive(Subcommand, Debug)]
pub enum StoreAction {
    /// List stored items
    List {
        /// Print machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Import a file into the local user store
    Import {
        /// Path to the file to import
        file: PathBuf,
    },
}

#[derive(Debug, Serialize)]
struct BundleInspectInfo {
    bundle_name: String,
    bundle_id: Option<String>,
    display_name: Option<String>,
    short_version: Option<String>,
    version: Option<String>,
    executable: Option<String>,
    embedded_profile: Option<ProvisioningProfile>,
}

pub fn run_command(command: Commands) -> Result<i32> {
    match command {
        Commands::Gui { .. } => unreachable!("GUI command handled in main()"),
        Commands::Sign(args) => {
            let SignArgs {
                input,
                output,
                p12,
                password,
                cert,
                key,
                adhoc,
                profile,
                bundle_id,
                display_name,
                short_version,
                version_code,
                entitlements,
                ignore_plugins,
                no_get_task_allow,
                compression,
                sha256_only,
                allow_expired,
                json,
            } = *args;
            let certificate = resolve_cert_source(p12, password, cert, key, adhoc)?;
            let mut options = SigningOptions::with_defaults(input, output, certificate);
            options.provisioning_profile = profile;
            options.new_app_id = bundle_id;
            options.new_display_name = display_name;
            options.new_short_version = short_version;
            options.new_version = version_code;
            options.custom_entitlements = entitlements;
            options.ignore_plugins = ignore_plugins;
            options.skip_get_task_allow = no_get_task_allow;
            options.compression_level = compression;
            options.sha256_only = sha256_only;
            options.allow_expired = allow_expired;

            let report = sign_app(&options, |event| {
                if !json {
                    match event {
                        ProgressEvent::Status(msg) => println!("{msg}"),
                        ProgressEvent::DownloadProgress { downloaded, total } => {
                            if let Some(t) = total {
                                let pct = if t > 0 {
                                    (downloaded as f64 / t as f64) * 100.0
                                } else {
                                    0.0
                                };
                                eprint!("\rDownloading: {downloaded}/{t} bytes ({pct:.1}%)");
                                if downloaded >= t {
                                    eprintln!();
                                }
                            }
                        }
                        ProgressEvent::Log(_) | ProgressEvent::StepProgress(_) => {}
                    }
                }
            })?;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| SignerError::Validation(e.to_string()))?
                );
            } else {
                println!(
                    "Signed {} bundle(s), {} binary/binaries -> {}",
                    report.signed_bundles.len(),
                    report.signed_binaries,
                    report.output_path.display()
                );
                if !report.warnings.is_empty() {
                    println!("Warnings:");
                    for w in &report.warnings {
                        println!("  - {w}");
                    }
                }
            }
            Ok(0)
        }
        Commands::Inspect {
            file,
            password,
            json,
        } => {
            if !file.exists() {
                return Err(SignerError::Validation(format!(
                    "File not found: {}",
                    file.display()
                )));
            }
            let ext = file
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();

            match ext.as_str() {
                "mobileprovision" => {
                    let profile = ProvisioningProfile::from_file(&file)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&profile)
                                .map_err(|e| SignerError::Validation(e.to_string()))?
                        );
                    } else {
                        println!("Provisioning Profile: {}", profile.name);
                        println!("  File:    {}", profile.filename.display());
                        println!("  Team ID: {}", profile.team_id);
                        println!("  App ID:  {}", profile.app_id);
                        println!("  Created: {}", profile.created.to_rfc3339());
                        println!(
                            "  Expires: {}{}",
                            profile.expires.to_rfc3339(),
                            if profile.is_expired() {
                                " (EXPIRED)"
                            } else {
                                ""
                            }
                        );
                        println!("  Wildcard: {}", profile.is_wildcard());
                    }
                }
                "p12" | "pfx" => {
                    let pw = password
                        .or_else(|| std::env::var("IOS_APP_SIGNER_PASSWORD").ok())
                        .unwrap_or_default();
                    let creds = load_credentials(&CertificateSource::Pkcs12 {
                        path: file.clone(),
                        password: pw,
                    })?
                    .ok_or_else(|| SignerError::Certificate("No credentials loaded".into()))?;
                    let info = inspect_certificate(&creds, Some(file));
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&info)
                                .map_err(|e| SignerError::Validation(e.to_string()))?
                        );
                    } else {
                        println!(
                            "Certificate: {}",
                            info.common_name.as_deref().unwrap_or("(unknown)")
                        );
                        println!("  Team ID:   {}", info.team_id.as_deref().unwrap_or("-"));
                        println!("  Issuer:    {}", info.issuer_cn.as_deref().unwrap_or("-"));
                        println!("  Valid From: {}", info.not_before.to_rfc3339());
                        println!(
                            "  Expires:   {}{}",
                            info.not_after.to_rfc3339(),
                            if info.is_expired { " (EXPIRED)" } else { "" }
                        );
                    }
                }
                "ipa" => {
                    let temp = TempDir::new()?;
                    extract_zip_to(&file, temp.path())?;
                    let payload = find_payload_dir(temp.path())?;
                    let mut bundles = Vec::new();
                    for entry in fs::read_dir(payload)? {
                        let p = entry?.path();
                        if p.is_dir() {
                            bundles.push(inspect_bundle(&p)?);
                        }
                    }
                    print_bundles(&bundles, json)?;
                }
                "app" | "appex" => {
                    let bundles = vec![inspect_bundle(&file)?];
                    print_bundles(&bundles, json)?;
                }
                other => {
                    return Err(SignerError::UnsupportedInput(format!(
                        "Cannot inspect '.{other}' (supported: mobileprovision, p12, pfx, ipa, app, appex)"
                    )));
                }
            }
            Ok(0)
        }
        Commands::Verify { file, json } => {
            let report = verify_path(&file)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| SignerError::Validation(e.to_string()))?
                );
            } else {
                println!(
                    "Target: {} -> {}",
                    report.target.display(),
                    if report.valid { "VALID" } else { "INVALID" }
                );
                if let Some(cr) = report.code_resources_present {
                    println!(
                        "  CodeResources: {}",
                        if cr { "present" } else { "missing" }
                    );
                }
                for b in &report.binaries {
                    println!(
                        "  Binary: {} (signed={}, fat={}, slices={}, cms={}, hashes_match={:?})",
                        b.path, b.signed, b.is_fat, b.slices, b.cms_present, b.hashes_match
                    );
                }
                for err in &report.errors {
                    eprintln!("  Error: {err}");
                }
            }
            Ok(if report.valid { 0 } else { 1 })
        }
        Commands::Profiles { action } => match action {
            StoreAction::List { json } => {
                let profiles = discover_profiles();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&profiles)
                            .map_err(|e| SignerError::Validation(e.to_string()))?
                    );
                } else if profiles.is_empty() {
                    println!(
                        "No provisioning profiles found in {}",
                        config::profiles_dir().display()
                    );
                } else {
                    for p in profiles {
                        println!(
                            "{} ({}) - appID={} expires={}{}",
                            p.name,
                            p.team_id,
                            p.app_id,
                            p.expires.format("%Y-%m-%d"),
                            if p.is_expired() { " [EXPIRED]" } else { "" }
                        );
                        println!("  {}", p.filename.display());
                    }
                }
                Ok(0)
            }
            StoreAction::Import { file } => {
                let dest = config::import_profile(&file)?;
                let profile = ProvisioningProfile::from_file(&dest)?;
                println!(
                    "Imported profile '{}' ({}) -> {}",
                    profile.name,
                    profile.app_id,
                    dest.display()
                );
                Ok(0)
            }
        },
        Commands::Certs { action } => match action {
            StoreAction::List { json } => {
                let certs = config::list_stored_certs();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&certs)
                            .map_err(|e| SignerError::Validation(e.to_string()))?
                    );
                } else if certs.is_empty() {
                    println!("No certificates found in {}", config::certs_dir().display());
                } else {
                    for c in certs {
                        println!("{}", c.display());
                    }
                }
                Ok(0)
            }
            StoreAction::Import { file } => {
                let dest = config::import_cert(&file)?;
                println!("Imported certificate -> {}", dest.display());
                Ok(0)
            }
        },
    }
}

fn resolve_cert_source(
    p12: Option<PathBuf>,
    password: Option<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    adhoc: bool,
) -> Result<CertificateSource> {
    if adhoc {
        return Ok(CertificateSource::AdHoc);
    }
    if let Some(path) = p12 {
        let pw = password
            .or_else(|| std::env::var("IOS_APP_SIGNER_PASSWORD").ok())
            .unwrap_or_default();
        return Ok(CertificateSource::Pkcs12 { path, password: pw });
    }
    match (cert, key) {
        (Some(cert_path), Some(key_path)) => Ok(CertificateSource::Pem {
            cert_path,
            key_path,
        }),
        (Some(_), None) | (None, Some(_)) => Err(SignerError::Validation(
            "Both --cert and --key are required for PEM signing".into(),
        )),
        (None, None) => Err(SignerError::Validation(
            "Provide --p12 <PATH>, --cert/--key, or --adhoc".into(),
        )),
    }
}

fn inspect_bundle(bundle_path: &Path) -> Result<BundleInspectInfo> {
    let info_plist = bundle_path.join("Info.plist");
    let (bundle_id, display_name, short_version, version, executable) = if info_plist.is_file() {
        (
            plist_util::get_string_key(&info_plist, "CFBundleIdentifier")?,
            plist_util::get_string_key(&info_plist, "CFBundleDisplayName")?,
            plist_util::get_string_key(&info_plist, "CFBundleShortVersionString")?,
            plist_util::get_string_key(&info_plist, "CFBundleVersion")?,
            plist_util::get_string_key(&info_plist, "CFBundleExecutable")?,
        )
    } else {
        (None, None, None, None, None)
    };
    let embedded = bundle_path.join("embedded.mobileprovision");
    let embedded_profile = if embedded.is_file() {
        ProvisioningProfile::from_file(&embedded).ok()
    } else {
        None
    };

    Ok(BundleInspectInfo {
        bundle_name: bundle_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string(),
        bundle_id,
        display_name,
        short_version,
        version,
        executable,
        embedded_profile,
    })
}

fn print_bundles(bundles: &[BundleInspectInfo], json: bool) -> Result<()> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(bundles)
                .map_err(|e| SignerError::Validation(e.to_string()))?
        );
    } else {
        for b in bundles {
            println!("Bundle: {}", b.bundle_name);
            println!("  Bundle ID:    {}", b.bundle_id.as_deref().unwrap_or("-"));
            println!(
                "  Display Name: {}",
                b.display_name.as_deref().unwrap_or("-")
            );
            println!(
                "  Version:      {} ({})",
                b.short_version.as_deref().unwrap_or("-"),
                b.version.as_deref().unwrap_or("-")
            );
            println!("  Executable:   {}", b.executable.as_deref().unwrap_or("-"));
            if let Some(ref prof) = b.embedded_profile {
                println!(
                    "  Profile:      {} ({}, team={}, expires={})",
                    prof.name,
                    prof.app_id,
                    prof.team_id,
                    prof.expires.format("%Y-%m-%d")
                );
            }
        }
    }
    Ok(())
}

fn find_payload_dir(root: &Path) -> Result<PathBuf> {
    let canonical = root.join("Payload");
    if canonical.is_dir() {
        return Ok(canonical);
    }
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir()
            && entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("payload")
        {
            return Ok(p);
        }
    }
    Err(SignerError::UnsupportedInput(
        "No Payload/ directory found inside IPA".into(),
    ))
}
