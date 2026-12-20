use crate::archive::{
    copy_dir_recursive, create_zip_from_dir, download_url_to, extract_deb_to_payload,
    extract_zip_to,
};
use crate::cert::{inspect_certificate, load_credentials, CertificateInfo, CertificateSource};
use crate::config;
use crate::error::{Result, SignerError};
use crate::plist_util;
use crate::profile::ProvisioningProfile;
use serde::Serialize;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use walkdir::WalkDir;
use zsign_rs::macho::{
    check_signature, sign_any_macho, sign_macho_adhoc, sign_macho_sha256_only, MachOFile,
};
use zsign_rs::{CodeResourcesBuilder, SigningCredentials};

#[derive(Debug, Clone)]
pub struct SigningOptions {
    pub input: String,
    pub output: PathBuf,
    pub certificate: CertificateSource,
    pub provisioning_profile: Option<PathBuf>,
    pub new_app_id: Option<String>,
    pub new_display_name: Option<String>,
    pub new_short_version: Option<String>,
    pub new_version: Option<String>,
    pub custom_entitlements: Option<PathBuf>,
    pub ignore_plugins: bool,
    pub skip_get_task_allow: bool,
    pub compression_level: u32,
    pub sha256_only: bool,
    pub allow_expired: bool,
}

impl SigningOptions {
    pub fn with_defaults(input: String, output: PathBuf, certificate: CertificateSource) -> Self {
        Self {
            input,
            output,
            certificate,
            provisioning_profile: None,
            new_app_id: None,
            new_display_name: None,
            new_short_version: None,
            new_version: None,
            custom_entitlements: None,
            ignore_plugins: false,
            skip_get_task_allow: false,
            compression_level: 6,
            sha256_only: false,
            allow_expired: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ProgressEvent {
    Status(String),
    Log(String),
    DownloadProgress { downloaded: u64, total: Option<u64> },
    StepProgress(f64),
}

#[derive(Debug, Clone, Serialize)]
pub struct SigningReport {
    pub output_path: PathBuf,
    pub signed_bundles: Vec<String>,
    pub signed_binaries: usize,
    pub warnings: Vec<String>,
    pub certificate_info: Option<CertificateInfo>,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BinaryVerifyInfo {
    pub path: String,
    pub signed: bool,
    pub is_fat: bool,
    pub slices: usize,
    pub identifier: Option<String>,
    pub sha1_pages: Option<usize>,
    pub sha256_pages: Option<usize>,
    pub cms_present: bool,
    pub hashes_match: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub target: PathBuf,
    pub valid: bool,
    pub code_resources_present: Option<bool>,
    pub binaries: Vec<BinaryVerifyInfo>,
    pub errors: Vec<String>,
}

pub fn sign_app<F>(options: &SigningOptions, mut on_event: F) -> Result<SigningReport>
where
    F: FnMut(ProgressEvent),
{
    let input_trimmed = options.input.trim();
    if input_trimmed.is_empty() {
        return Err(SignerError::Validation("Input path or URL is empty".into()));
    }

    if let Some(ref ent_path) = options.custom_entitlements {
        if !ent_path.is_file() {
            return Err(SignerError::Validation(format!(
                "Entitlements file not found: {}",
                ent_path.display()
            )));
        }
    }

    let source_path = match &options.certificate {
        CertificateSource::Pkcs12 { path, .. } => Some(path.clone()),
        CertificateSource::Pem { cert_path, .. } => Some(cert_path.clone()),
        CertificateSource::AdHoc => None,
    };

    emit_status(&mut on_event, "Loading signing credentials");
    let credentials = load_credentials(&options.certificate)?;
    let cert_info = credentials
        .as_ref()
        .map(|creds| inspect_certificate(creds, source_path));

    if let Some(ref info) = cert_info {
        if info.is_expired && !options.allow_expired {
            return Err(SignerError::Certificate(format!(
                "Signing certificate expired on {} (pass --allow-expired to override)",
                info.not_after.format("%Y-%m-%d %H:%M:%S UTC")
            )));
        }
    }

    on_event(ProgressEvent::StepProgress(0.05));

    let temp_dir = TempDir::new()?;
    let working_dir = temp_dir.path().join("out");
    let egg_dir = temp_dir.path().join("eggs");
    fs::create_dir_all(&working_dir)?;
    fs::create_dir_all(&egg_dir)?;

    let is_http = input_trimmed.to_ascii_lowercase().starts_with("http://")
        || input_trimmed.to_ascii_lowercase().starts_with("https://");

    let input_path: PathBuf = if is_http {
        let ext = url_extension(input_trimmed).ok_or_else(|| {
            SignerError::UnsupportedInput(format!(
                "Remote URL must end in .ipa or .deb: {input_trimmed}"
            ))
        })?;
        if ext != "ipa" && ext != "deb" {
            return Err(SignerError::UnsupportedInput(format!(
                "Remote URL extension '.{ext}' is unsupported (expected .ipa or .deb)"
            )));
        }
        let dl_path = temp_dir.path().join(format!("download.{ext}"));
        emit_status(&mut on_event, &format!("Downloading {input_trimmed}"));
        download_url_to(input_trimmed, &dl_path, |downloaded, total| {
            on_event(ProgressEvent::DownloadProgress { downloaded, total });
        })?;
        dl_path
    } else {
        let path = PathBuf::from(input_trimmed);
        if !path.exists() {
            return Err(SignerError::Validation(format!(
                "Input file not found: {}",
                path.display()
            )));
        }
        path
    };

    on_event(ProgressEvent::StepProgress(0.20));

    let input_ext = lowercase_ext(&input_path);
    let mut payload_dir = working_dir.join("Payload");

    match input_ext.as_str() {
        "deb" => {
            emit_status(&mut on_event, "Extracting .deb package");
            extract_deb_to_payload(&input_path, temp_dir.path(), &payload_dir)?;
        }
        "ipa" => {
            emit_status(&mut on_event, "Extracting .ipa archive");
            extract_zip_to(&input_path, &working_dir)?;
            payload_dir = normalize_payload_dir(&working_dir)?;
        }
        "app" | "appex" => {
            if !input_path.is_dir() {
                return Err(SignerError::UnsupportedInput(format!(
                    "Expected a directory for .{input_ext}: {}",
                    input_path.display()
                )));
            }
            let name = input_path.file_name().ok_or_else(|| {
                SignerError::UnsupportedInput("Invalid bundle directory name".into())
            })?;
            fs::create_dir_all(&payload_dir)?;
            emit_status(
                &mut on_event,
                &format!("Copying {} to Payload/", name.to_string_lossy()),
            );
            copy_dir_recursive(&input_path, &payload_dir.join(name))?;
        }
        "xcarchive" => {
            if !input_path.is_dir() {
                return Err(SignerError::UnsupportedInput(format!(
                    "Expected a directory for .xcarchive: {}",
                    input_path.display()
                )));
            }
            let apps_dir = input_path.join("Products/Applications");
            if !apps_dir.is_dir() {
                return Err(SignerError::UnsupportedInput(
                    "xcarchive does not contain Products/Applications/".into(),
                ));
            }
            emit_status(
                &mut on_event,
                "Copying Products/Applications/ from xcarchive",
            );
            copy_dir_recursive(&apps_dir, &payload_dir)?;
        }
        other => {
            return Err(SignerError::UnsupportedInput(format!(
                "Unsupported input file extension '.{other}' (expected ipa, deb, app, appex, xcarchive)"
            )));
        }
    }

    if !payload_dir.is_dir() {
        return Err(SignerError::UnsupportedInput(
            "Payload directory does not exist inside input archive".into(),
        ));
    }

    on_event(ProgressEvent::StepProgress(0.35));

    let new_app_id = clean_opt(&options.new_app_id);
    let new_display_name = clean_opt(&options.new_display_name);
    let new_short_version = clean_opt(&options.new_short_version);
    let new_version = clean_opt(&options.new_version);

    let mut signed_bundles = Vec::new();
    let mut signed_binaries = 0usize;
    let mut warnings = Vec::new();
    let mut egg_count = 0usize;

    let mut payload_entries: Vec<PathBuf> = fs::read_dir(&payload_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    payload_entries.sort();

    if payload_entries.is_empty() {
        return Err(SignerError::UnsupportedInput(
            "No app bundles found in Payload/".into(),
        ));
    }

    for app_bundle_path in &payload_entries {
        let bundle_name = app_bundle_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("app")
            .to_string();
        let info_plist = app_bundle_path.join("Info.plist");
        let embedded_profile_path = app_bundle_path.join("embedded.mobileprovision");
        let use_existing_profile =
            options.provisioning_profile.is_none() && embedded_profile_path.is_file();

        if info_plist.is_file() {
            let _ = plist_util::delete_key(&info_plist, "CFBundleResourceSpecification");
        }

        if let Some(ref profile_path) = options.provisioning_profile {
            if !profile_path.is_file() {
                return Err(SignerError::Profile(format!(
                    "Provisioning profile not found: {}",
                    profile_path.display()
                )));
            }
            if embedded_profile_path.exists() {
                fs::remove_file(&embedded_profile_path)?;
            }
            emit_status(&mut on_event, "Embedding provisioning profile");
            fs::copy(profile_path, &embedded_profile_path)?;
        }

        let existing_bundle_id = if info_plist.is_file() {
            plist_util::get_string_key(&info_plist, "CFBundleIdentifier")?
        } else {
            None
        };

        // Resolve entitlements bytes.
        let entitlements_bytes: Option<Vec<u8>> = if let Some(ref custom_path) =
            options.custom_entitlements
        {
            emit_status(
                &mut on_event,
                &format!("Using custom entitlements from {}", custom_path.display()),
            );
            let mut raw = fs::read(custom_path)?;
            if options.skip_get_task_allow {
                raw = strip_get_task_allow_from_plist(&raw)?;
            }
            Some(raw)
        } else if options.provisioning_profile.is_some() || use_existing_profile {
            let active_profile_path = options
                .provisioning_profile
                .as_deref()
                .unwrap_or(&embedded_profile_path);
            emit_status(&mut on_event, "Parsing provisioning profile entitlements");
            match ProvisioningProfile::from_file(active_profile_path) {
                Ok(mut profile) => {
                    if profile.is_expired() && !options.allow_expired {
                        return Err(SignerError::Profile(format!(
                            "Provisioning profile '{}' expired on {}",
                            profile.name,
                            profile.expires.format("%Y-%m-%d %H:%M:%S UTC")
                        )));
                    }
                    if options.skip_get_task_allow && profile.remove_get_task_allow() {
                        emit_status(&mut on_event, "Removed get-task-allow entitlement");
                    }
                    if profile.is_wildcard() {
                        let prefix = profile.wildcard_prefix().unwrap_or("");
                        if let Some(ref target_id) = new_app_id {
                            if target_id.starts_with(prefix) {
                                profile.update_true_app_id(target_id)?;
                            } else {
                                return Err(SignerError::Validation(format!(
                                    "New App ID '{target_id}' does not match wildcard profile '{}'",
                                    profile.app_id
                                )));
                            }
                        } else if let Some(ref existing_id) = existing_bundle_id {
                            profile.update_true_app_id(existing_id)?;
                        }
                    } else if let Some(ref target_id) = new_app_id {
                        if target_id != &profile.app_id {
                            return Err(SignerError::Validation(format!(
                                "Unable to change App ID to '{target_id}', provisioning profile '{}' only allows '{}'",
                                profile.name, profile.app_id
                            )));
                        }
                    }
                    Some(profile.entitlements_xml()?)
                }
                Err(e) => {
                    if options.provisioning_profile.is_some() {
                        return Err(e);
                    }
                    let msg = format!("Could not parse existing embedded.mobileprovision: {e}");
                    warnings.push(msg.clone());
                    emit_status(&mut on_event, &msg);
                    None
                }
            }
        } else {
            None
        };

        // Ensure main executable has 0755 permissions.
        if info_plist.is_file() {
            if let Some(exec_name) = plist_util::get_string_key(&info_plist, "CFBundleExecutable")?
            {
                let exec_path = app_bundle_path.join(exec_name);
                if exec_path.is_file() {
                    let _ = fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755));
                }
            }
        }

        // Apply Info.plist customizations.
        if let Some(ref target_id) = new_app_id {
            if let Some(ref old_id) = existing_bundle_id {
                let mut cb = |msg: &str| emit_status(&mut on_event, msg);
                update_nested_extension_ids(
                    app_bundle_path,
                    old_id,
                    target_id,
                    options.ignore_plugins,
                    &mut cb,
                )?;
            }
            if info_plist.is_file() {
                emit_status(&mut on_event, &format!("Changing App ID to {target_id}"));
                plist_util::set_string_key(&info_plist, "CFBundleIdentifier", target_id)?;
            }
        }
        if let Some(ref name) = new_display_name {
            if info_plist.is_file() {
                emit_status(&mut on_event, &format!("Changing Display Name to {name}"));
                plist_util::set_string_key(&info_plist, "CFBundleDisplayName", name)?;
            }
        }
        if let Some(ref ver) = new_version {
            if info_plist.is_file() {
                emit_status(&mut on_event, &format!("Changing Build Version to {ver}"));
                plist_util::set_string_key(&info_plist, "CFBundleVersion", ver)?;
            }
        }
        if let Some(ref short_ver) = new_short_version {
            if info_plist.is_file() {
                emit_status(
                    &mut on_event,
                    &format!("Changing Short Version to {short_ver}"),
                );
                plist_util::set_string_key(&info_plist, "CFBundleShortVersionString", short_ver)?;
            }
        }

        on_event(ProgressEvent::StepProgress(0.50));

        // Recursively sign .egg archives inside the bundle.
        {
            let mut cb = |msg: &str| emit_status(&mut on_event, msg);
            sign_eggs_recursive(
                app_bundle_path,
                &egg_dir,
                &mut egg_count,
                credentials.as_ref(),
                options.sha256_only,
                options.compression_level,
                &mut signed_binaries,
                &mut cb,
            )?;
        }

        // Sign standalone dylibs/.so binaries outside nested bundles first.
        let standalone_dylibs = find_standalone_dylibs(app_bundle_path);
        for dylib in standalone_dylibs {
            emit_status(
                &mut on_event,
                &format!("Signing {}", display_rel(&dylib, &payload_dir)),
            );
            let ident = dylib
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("dylib");
            sign_macho_file(
                &dylib,
                ident,
                None,
                credentials.as_ref(),
                None,
                None,
                options.sha256_only,
            )?;
            signed_binaries += 1;
        }

        on_event(ProgressEvent::StepProgress(0.65));

        // Collect all bundles (nested + main) and sign deepest-first.
        let mut bundles = collect_bundles(app_bundle_path);
        bundles.sort_by_key(|(path, depth)| (std::cmp::Reverse(*depth), path.clone()));

        for (bundle_path, _depth) in &bundles {
            let ext = lowercase_ext(bundle_path);
            let is_app_or_appex = ext == "app" || ext == "appex";
            let is_main = bundle_path == app_bundle_path;

            let bundle_id = get_bundle_identifier(bundle_path);
            let main_exec = get_bundle_main_executable(bundle_path);

            // 1. Sign immediate non-main Mach-O binaries belonging directly to this bundle.
            let immediate_binaries = find_immediate_macho_binaries(bundle_path, &main_exec);
            for bin_path in immediate_binaries {
                emit_status(
                    &mut on_event,
                    &format!("Signing {}", display_rel(&bin_path, &payload_dir)),
                );
                let ident = bin_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&bundle_id);
                sign_macho_file(
                    &bin_path,
                    ident,
                    None,
                    credentials.as_ref(),
                    None,
                    None,
                    options.sha256_only,
                )?;
                signed_binaries += 1;
            }

            // 2. Generate _CodeSignature/CodeResources (hashes all signed nested bundles & resources).
            let code_resources_bytes = CodeResourcesBuilder::new(bundle_path)?.scan()?.build()?;
            let codesig_dir = bundle_path.join("_CodeSignature");
            fs::create_dir_all(&codesig_dir)?;
            fs::write(codesig_dir.join("CodeResources"), &code_resources_bytes)?;

            // 3. Sign main executable of this bundle with CodeResources (and Info.plist + entitlements for .app/.appex).
            if main_exec.is_file() {
                let ent_for_exec = if is_app_or_appex {
                    entitlements_bytes.as_deref()
                } else {
                    None
                };
                let info_for_exec = if is_app_or_appex {
                    let p = bundle_path.join("Info.plist");
                    if p.is_file() {
                        Some(fs::read(&p)?)
                    } else {
                        None
                    }
                } else {
                    None
                };

                emit_status(
                    &mut on_event,
                    &format!(
                        "Signing {}{}",
                        display_rel(bundle_path, &payload_dir),
                        if ent_for_exec.is_some() {
                            " with entitlements"
                        } else {
                            ""
                        }
                    ),
                );
                sign_macho_file(
                    &main_exec,
                    &bundle_id,
                    ent_for_exec,
                    credentials.as_ref(),
                    info_for_exec.as_deref(),
                    Some(&code_resources_bytes),
                    options.sha256_only,
                )?;
                signed_binaries += 1;
            } else if is_main {
                let msg = format!(
                    "Main executable not found for bundle '{}'",
                    bundle_path.display()
                );
                warnings.push(msg.clone());
                emit_status(&mut on_event, &msg);
            }
        }

        // Verify signed bundle.
        let verify_res = verify_bundle(app_bundle_path, credentials.is_some())?;
        if !verify_res.valid {
            return Err(SignerError::Verification(format!(
                "Signature verification failed for '{bundle_name}': {}",
                verify_res.errors.join("; ")
            )));
        }
        signed_bundles.push(bundle_name);
    }

    on_event(ProgressEvent::StepProgress(0.85));

    // Package output.
    if options.output.exists() {
        if options.output.is_dir() {
            fs::remove_dir_all(&options.output)?;
        } else {
            fs::remove_file(&options.output)?;
        }
    }

    let output_ext = lowercase_ext(&options.output);
    match output_ext.as_str() {
        "ipa" => {
            emit_status(&mut on_event, "Packaging output IPA");
            create_zip_from_dir(&working_dir, &options.output, options.compression_level)?;
        }
        "app" | "appex" => {
            let first = payload_entries.first().ok_or_else(|| {
                SignerError::UnsupportedInput("No bundle available to copy to output".into())
            })?;
            emit_status(
                &mut on_event,
                &format!("Copying signed bundle to {}", options.output.display()),
            );
            copy_dir_recursive(first, &options.output)?;
        }
        other => {
            return Err(SignerError::UnsupportedInput(format!(
                "Unsupported output extension '.{other}' (expected .ipa, .app, or .appex)"
            )));
        }
    }

    on_event(ProgressEvent::StepProgress(1.0));
    emit_status(
        &mut on_event,
        &format!("Done, output at {}", options.output.display()),
    );

    Ok(SigningReport {
        output_path: options.output.clone(),
        signed_bundles,
        signed_binaries,
        warnings,
        certificate_info: cert_info,
        verified: true,
    })
}

fn emit_status<F: FnMut(ProgressEvent)>(on_event: &mut F, msg: &str) {
    config::write_log(msg);
    on_event(ProgressEvent::Status(msg.to_string()));
    on_event(ProgressEvent::Log(msg.to_string()));
}

/// Verify code signature structure and page hashes on an `.ipa`, `.app`, `.appex`, or Mach-O file.
pub fn verify_path(path: &Path) -> Result<VerifyReport> {
    if !path.exists() {
        return Err(SignerError::Validation(format!(
            "Target path not found: {}",
            path.display()
        )));
    }

    if path.is_dir() {
        return verify_bundle(path, false);
    }

    let ext = lowercase_ext(path);
    if ext == "ipa" {
        let temp_dir = TempDir::new()?;
        let out_dir = temp_dir.path().join("ipa");
        extract_zip_to(path, &out_dir)?;
        let payload_dir = normalize_payload_dir(&out_dir)?;
        let mut all_binaries = Vec::new();
        let mut errors = Vec::new();
        let mut valid = true;
        let mut cr_present = Some(true);

        let mut found_bundle = false;
        for entry in fs::read_dir(&payload_dir)? {
            let entry_path = entry?.path();
            if entry_path.is_dir() {
                found_bundle = true;
                let report = verify_bundle(&entry_path, false)?;
                if !report.valid {
                    valid = false;
                }
                if report.code_resources_present == Some(false) {
                    cr_present = Some(false);
                }
                all_binaries.extend(report.binaries);
                errors.extend(report.errors);
            }
        }
        if !found_bundle {
            valid = false;
            errors.push("No bundle directory found under Payload/".into());
            cr_present = Some(false);
        }
        Ok(VerifyReport {
            target: path.to_path_buf(),
            valid,
            code_resources_present: cr_present,
            binaries: all_binaries,
            errors,
        })
    } else {
        let info = verify_macho_binary(path, false)?;
        let mut errors = Vec::new();
        let valid = info.signed && info.hashes_match.unwrap_or(true);
        if !info.signed {
            errors.push(format!("Binary '{}' is not signed", path.display()));
        } else if info.hashes_match == Some(false) {
            errors.push(format!(
                "Code directory hash mismatch in '{}'",
                path.display()
            ));
        }
        Ok(VerifyReport {
            target: path.to_path_buf(),
            valid,
            code_resources_present: None,
            binaries: vec![info],
            errors,
        })
    }
}

fn verify_bundle(bundle_path: &Path, require_cms: bool) -> Result<VerifyReport> {
    let mut errors = Vec::new();
    let cr_path = bundle_path.join("_CodeSignature/CodeResources");
    let cr_present = cr_path.is_file();
    if !cr_present {
        errors.push(format!(
            "Missing _CodeSignature/CodeResources in '{}'",
            bundle_path.display()
        ));
    }

    let main_exec = get_bundle_main_executable(bundle_path);
    let mut binaries = Vec::new();
    let mut valid = cr_present;

    if main_exec.is_file() {
        let info = verify_macho_binary(&main_exec, require_cms)?;
        if !info.signed {
            valid = false;
            errors.push(format!(
                "Main executable '{}' is not signed",
                main_exec.display()
            ));
        } else if info.hashes_match == Some(false) {
            valid = false;
            errors.push(format!(
                "Main executable '{}' code page hash mismatch",
                main_exec.display()
            ));
        } else if require_cms && !info.cms_present {
            valid = false;
            errors.push(format!(
                "Main executable '{}' is missing CMS signature blob",
                main_exec.display()
            ));
        }
        binaries.push(info);
    } else {
        valid = false;
        errors.push(format!(
            "Main executable '{}' not found",
            main_exec.display()
        ));
    }

    Ok(VerifyReport {
        target: bundle_path.to_path_buf(),
        valid,
        code_resources_present: Some(cr_present),
        binaries,
        errors,
    })
}

fn verify_macho_binary(path: &Path, _require_cms: bool) -> Result<BinaryVerifyInfo> {
    let macho = MachOFile::open(path)?;
    if macho.is_fat() {
        let slices = macho.slices();
        let all_signed = !slices.is_empty()
            && slices
                .iter()
                .all(|s| s.code_sig_offset.is_some() && s.code_sig_size.unwrap_or(0) > 0);
        return Ok(BinaryVerifyInfo {
            path: path.display().to_string(),
            signed: all_signed,
            is_fat: true,
            slices: slices.len(),
            identifier: None,
            sha1_pages: None,
            sha256_pages: None,
            cms_present: all_signed,
            hashes_match: None,
        });
    }

    let report = check_signature(path)?;
    Ok(BinaryVerifyInfo {
        path: path.display().to_string(),
        signed: report.signed,
        is_fat: false,
        slices: 1,
        identifier: report.identifier,
        sha1_pages: report.sha1_pages,
        sha256_pages: report.sha256_pages,
        cms_present: report.cms_present,
        hashes_match: Some(report.hashes_match),
    })
}

#[allow(clippy::too_many_arguments)]
fn sign_eggs_recursive<F>(
    root_dir: &Path,
    egg_work_root: &Path,
    egg_count: &mut usize,
    credentials: Option<&SigningCredentials>,
    sha256_only: bool,
    compression_level: u32,
    signed_binaries: &mut usize,
    emit_status: &mut F,
) -> Result<()>
where
    F: FnMut(&str),
{
    let eggs: Vec<PathBuf> = WalkDir::new(root_dir)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .map(|e| e.into_path())
        .filter(|p| p.is_file() && lowercase_ext(p) == "egg")
        .collect();

    for egg_path in eggs {
        *egg_count += 1;
        let current_egg_dir = egg_work_root.join(format!("egg{egg_count}"));
        let name = egg_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("archive.egg");
        emit_status(&format!("Extracting {name}"));
        if let Err(e) = extract_zip_to(&egg_path, &current_egg_dir) {
            emit_status(&format!("Warning: could not extract {name}: {e}"));
            continue;
        }

        sign_eggs_recursive(
            &current_egg_dir,
            egg_work_root,
            egg_count,
            credentials,
            sha256_only,
            compression_level,
            signed_binaries,
            emit_status,
        )?;

        let inner_machos: Vec<PathBuf> = WalkDir::new(&current_egg_dir)
            .min_depth(1)
            .into_iter()
            .filter_map(|e| e.ok())
            .map(|e| e.into_path())
            .filter(|p| p.is_file() && is_macho_binary(p))
            .collect();

        for macho_path in inner_machos {
            let ident = macho_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("egg-binary");
            sign_macho_file(
                &macho_path,
                ident,
                None,
                credentials,
                None,
                None,
                sha256_only,
            )?;
            *signed_binaries += 1;
        }

        emit_status(&format!("Compressing {name}"));
        create_zip_from_dir(&current_egg_dir, &egg_path, compression_level)?;
    }

    Ok(())
}

fn sign_macho_file(
    binary_path: &Path,
    identifier: &str,
    entitlements: Option<&[u8]>,
    credentials: Option<&SigningCredentials>,
    info_plist: Option<&[u8]>,
    code_resources: Option<&[u8]>,
    sha256_only: bool,
) -> Result<()> {
    let macho = MachOFile::open(binary_path)?;
    let signed_bytes = match credentials {
        Some(creds) => {
            if sha256_only {
                if macho.is_fat() {
                    return Err(SignerError::UnsupportedInput(format!(
                        "--sha256-only is not supported for FAT/Universal binary '{}'",
                        binary_path.display()
                    )));
                }
                sign_macho_sha256_only(
                    &macho,
                    identifier,
                    entitlements,
                    creds,
                    info_plist,
                    code_resources,
                )?
            } else {
                sign_any_macho(
                    &macho,
                    identifier,
                    entitlements,
                    creds,
                    info_plist,
                    code_resources,
                )?
            }
        }
        None => {
            if macho.is_fat() {
                return Err(SignerError::UnsupportedInput(format!(
                    "Ad-hoc signing is not supported for FAT/Universal binary '{}'",
                    binary_path.display()
                )));
            }
            sign_macho_adhoc(&macho, identifier, entitlements, info_plist, code_resources)?
        }
    };
    fs::write(binary_path, signed_bytes)?;
    Ok(())
}

fn update_nested_extension_ids<F>(
    dir: &Path,
    old_app_id: &str,
    new_app_id: &str,
    ignore_plugins: bool,
    emit_status: &mut F,
) -> Result<()>
where
    F: FnMut(&str),
{
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if !path.is_dir() {
            continue;
        }
        let ext = lowercase_ext(&path);
        let parent_is_plugins = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(|n| n == "PlugIns")
            .unwrap_or(false);

        if ext == "appex" || (ext == "app" && parent_is_plugins) {
            if ignore_plugins && parent_is_plugins {
                continue;
            }
            let plist_path = path.join("Info.plist");
            if plist_path.is_file() {
                if let Some(ext_id) = plist_util::get_string_key(&plist_path, "CFBundleIdentifier")?
                {
                    let new_ext_id = if let Some(suffix) = ext_id.strip_prefix(old_app_id) {
                        format!("{new_app_id}{suffix}")
                    } else {
                        ext_id
                    };
                    emit_status(&format!(
                        "Changing {} id to {new_ext_id}",
                        path.file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("extension")
                    ));
                    plist_util::set_string_key(&plist_path, "CFBundleIdentifier", &new_ext_id)?;
                }
                if plist_util::get_string_key(&plist_path, "WKCompanionAppBundleIdentifier")?
                    .is_some()
                {
                    plist_util::set_string_key(
                        &plist_path,
                        "WKCompanionAppBundleIdentifier",
                        new_app_id,
                    )?;
                }
                let _ =
                    plist_util::update_watchkit_extension_id(&plist_path, old_app_id, new_app_id)?;
            }
        }
        if !ignore_plugins
            || path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n != "PlugIns")
                .unwrap_or(true)
        {
            update_nested_extension_ids(
                &path,
                old_app_id,
                new_app_id,
                ignore_plugins,
                emit_status,
            )?;
        }
    }
    Ok(())
}

fn collect_bundles(root_bundle: &Path) -> Vec<(PathBuf, usize)> {
    let mut bundles = vec![(root_bundle.to_path_buf(), 0)];
    for entry in WalkDir::new(root_bundle)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if path.is_dir() && is_bundle_dir(path) {
            let depth = calculate_bundle_depth(path, root_bundle);
            bundles.push((path.to_path_buf(), depth));
        }
    }
    bundles
}

fn is_bundle_dir(path: &Path) -> bool {
    matches!(lowercase_ext(path).as_str(), "app" | "framework" | "appex")
}

fn calculate_bundle_depth(bundle: &Path, root: &Path) -> usize {
    let rel = bundle.strip_prefix(root).unwrap_or(bundle);
    rel.iter()
        .filter(|c| {
            let s = c.to_string_lossy().to_ascii_lowercase();
            s.ends_with(".app") || s.ends_with(".framework") || s.ends_with(".appex")
        })
        .count()
}

fn find_standalone_dylibs(bundle_path: &Path) -> Vec<PathBuf> {
    let mut dylibs: Vec<PathBuf> = WalkDir::new(bundle_path)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .map(|e| e.into_path())
        .filter(|p| {
            if !p.is_file() {
                return false;
            }
            if p.components().any(|c| c.as_os_str() == "_CodeSignature") {
                return false;
            }
            let ext = lowercase_ext(p);
            (ext == "dylib" || ext == "so") && is_macho_binary(p)
        })
        .collect();
    dylibs.sort();
    dylibs
}

fn find_immediate_macho_binaries(bundle_path: &Path, main_exec: &Path) -> Vec<PathBuf> {
    let mut binaries = Vec::new();
    for entry in WalkDir::new(bundle_path)
        .min_depth(1)
        .into_iter()
        .filter_entry(|e| {
            let p = e.path();
            !(p != bundle_path && p.is_dir() && is_bundle_dir(p))
        })
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if !path.is_file() || path == main_exec {
            continue;
        }
        if path.components().any(|c| c.as_os_str() == "_CodeSignature") {
            continue;
        }
        let ext = lowercase_ext(path);
        if ext == "dylib" || ext == "so" {
            // Standalone dylibs/.so files are already signed before bundle traversal.
            continue;
        }
        if is_macho_binary(path) {
            binaries.push(path.to_path_buf());
        }
    }
    binaries.sort();
    binaries
}

fn get_bundle_identifier(bundle_path: &Path) -> String {
    let info_plist = bundle_path.join("Info.plist");
    if info_plist.is_file() {
        if let Ok(Some(id)) = plist_util::get_string_key(&info_plist, "CFBundleIdentifier") {
            return id;
        }
    }
    bundle_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

fn get_bundle_main_executable(bundle_path: &Path) -> PathBuf {
    let ext = lowercase_ext(bundle_path);
    if ext == "framework" {
        let name = bundle_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("framework");
        return bundle_path.join(name);
    }
    let info_plist = bundle_path.join("Info.plist");
    if info_plist.is_file() {
        if let Ok(Some(exec)) = plist_util::get_string_key(&info_plist, "CFBundleExecutable") {
            return bundle_path.join(exec);
        }
    }
    let stem = bundle_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown");
    bundle_path.join(stem)
}

pub fn is_macho_binary(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }
    matches!(
        magic,
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
    )
}

fn strip_get_task_allow_from_plist(raw: &[u8]) -> Result<Vec<u8>> {
    let value: plist::Value = plist::from_bytes(raw)?;
    let mut dict = value.into_dictionary().ok_or_else(|| {
        SignerError::Validation("Custom entitlements plist root must be a dictionary".into())
    })?;
    dict.remove("get-task-allow");
    let mut buf = Vec::new();
    plist::to_writer_xml(&mut buf, &plist::Value::Dictionary(dict))?;
    Ok(buf)
}

/// Find `Payload/` case-insensitively on case-sensitive Linux filesystems and rename to `Payload/`.
fn normalize_payload_dir(working_dir: &Path) -> Result<PathBuf> {
    let canonical = working_dir.join("Payload");
    if canonical.is_dir() {
        return Ok(canonical);
    }
    for entry in fs::read_dir(working_dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir()
            && entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("payload")
        {
            fs::rename(&p, &canonical)?;
            return Ok(canonical);
        }
    }
    Ok(canonical)
}

fn clean_opt(val: &Option<String>) -> Option<String> {
    val.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn lowercase_ext(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn url_extension(url: &str) -> Option<String> {
    let no_frag = url.split('#').next().unwrap_or(url);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let file = no_query.rsplit('/').next()?;
    let ext = file.rsplit('.').next()?;
    if ext == file {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

fn display_rel(path: &Path, base: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .display()
        .to_string()
}
