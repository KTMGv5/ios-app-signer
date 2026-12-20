use chrono::{Duration as ChronoDuration, Utc};
use flate2::write::GzEncoder;
use flate2::Compression;
use ios_app_signer::archive::{create_zip_from_dir, extract_zip_to};
use ios_app_signer::cert::{inspect_certificate, load_credentials, CertificateSource};
use ios_app_signer::plist_util;
use ios_app_signer::profile::ProvisioningProfile;
use ios_app_signer::signer::{sign_app, verify_path, SigningOptions};
use pkcs8::{EncodePrivateKey, LineEnding};
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::RsaPrivateKey;
use sha2::Sha256;
use spki::der::Decode;
use spki::{EncodePublicKey, SubjectPublicKeyInfoOwned};
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;
use std::str::FromStr;
use std::time::Duration;
use tempfile::TempDir;
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::der::EncodePem;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;

const MH_MAGIC_64: u32 = 0xfeed_facf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const MH_EXECUTE: u32 = 2;
const MH_DYLIB: u32 = 6;
const LC_SEGMENT_64: u32 = 0x19;
const LC_CODE_SIGNATURE: u32 = 0x1d;

#[allow(clippy::too_many_arguments)]
fn write_segment_64(
    buf: &mut Vec<u8>,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
) {
    buf.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf.extend_from_slice(&72u32.to_le_bytes());
    let mut segname = [0u8; 16];
    let nb = name.as_bytes();
    segname[..nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
    buf.extend_from_slice(&segname);
    buf.extend_from_slice(&vmaddr.to_le_bytes());
    buf.extend_from_slice(&vmsize.to_le_bytes());
    buf.extend_from_slice(&fileoff.to_le_bytes());
    buf.extend_from_slice(&filesize.to_le_bytes());
    buf.extend_from_slice(&maxprot.to_le_bytes());
    buf.extend_from_slice(&initprot.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // nsects
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
}

fn build_minimal_arm64_macho(is_executable: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8192);
    let filetype = if is_executable { MH_EXECUTE } else { MH_DYLIB };
    let ncmds: u32 = if is_executable { 4 } else { 3 };
    let sizeofcmds: u32 = (if is_executable { 3 * 72 } else { 2 * 72 }) + 16;

    // mach_header_64 (32 bytes)
    buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // cpusubtype
    buf.extend_from_slice(&filetype.to_le_bytes());
    buf.extend_from_slice(&ncmds.to_le_bytes());
    buf.extend_from_slice(&sizeofcmds.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

    if is_executable {
        write_segment_64(&mut buf, "__PAGEZERO", 0, 0x1_0000_0000, 0, 0, 0, 0);
        write_segment_64(&mut buf, "__TEXT", 0x1_0000_0000, 0x1000, 0, 0x1000, 5, 5);
        write_segment_64(
            &mut buf,
            "__LINKEDIT",
            0x1_0000_1000,
            0x1000,
            0x1000,
            0x1000,
            1,
            1,
        );
    } else {
        write_segment_64(&mut buf, "__TEXT", 0, 0x1000, 0, 0x1000, 5, 5);
        write_segment_64(&mut buf, "__LINKEDIT", 0x1000, 0x1000, 0x1000, 0x1000, 1, 1);
    }

    // LC_CODE_SIGNATURE (16 bytes) pointing to trailing __LINKEDIT bytes
    buf.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    buf.extend_from_slice(&16u32.to_le_bytes());
    buf.extend_from_slice(&0x1000u32.to_le_bytes()); // dataoff
    buf.extend_from_slice(&0x1000u32.to_le_bytes()); // datasize

    buf.resize(8192, 0);
    // Marker byte inside __TEXT so code pages are non-empty.
    buf[0x800] = 0xc0;
    buf[0x801] = 0x03;
    buf[0x802] = 0x5f;
    buf[0x803] = 0xd6; // ret
    buf
}

fn generate_test_pem_identity(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let mut rng = rand::thread_rng();
    let rsa_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let signing_key = RsaSigningKey::<Sha256>::new(rsa_key.clone());

    let subject = Name::from_str("CN=Test iOS Developer,OU=TEAM123456").unwrap();
    let serial = SerialNumber::from(42u32);
    let validity = Validity::from_now(Duration::from_secs(3600 * 24)).unwrap();
    let pub_key_der = rsa_key.to_public_key().to_public_key_der().unwrap();
    let pub_key = SubjectPublicKeyInfoOwned::from_der(pub_key_der.as_ref()).unwrap();

    let cert = CertificateBuilder::new(
        Profile::Root,
        serial,
        validity,
        subject,
        pub_key,
        &signing_key,
    )
    .unwrap()
    .build::<rsa::pkcs1v15::Signature>()
    .unwrap();

    let cert_pem = cert.to_pem(LineEnding::LF).unwrap();
    let key_pem = rsa_key.to_pkcs8_pem(LineEnding::LF).unwrap();

    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    fs::write(&cert_path, cert_pem).unwrap();
    fs::write(&key_path, key_pem.as_bytes()).unwrap();
    (cert_path, key_path)
}

fn maybe_export_p12(cert_path: &Path, key_path: &Path, out_path: &Path, password: &str) -> bool {
    Command::new("openssl")
        .args([
            "pkcs12",
            "-export",
            "-inkey",
            key_path.to_str().unwrap(),
            "-in",
            cert_path.to_str().unwrap(),
            "-out",
            out_path.to_str().unwrap(),
            "-passout",
            &format!("pass:{password}"),
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn write_test_profile(
    path: &Path,
    name: &str,
    team_id: &str,
    app_id: &str,
    expires_offset_days: i64,
    include_get_task_allow: bool,
) {
    let created = (Utc::now() - ChronoDuration::days(1)).format("%Y-%m-%dT%H:%M:%SZ");
    let expires =
        (Utc::now() + ChronoDuration::days(expires_offset_days)).format("%Y-%m-%dT%H:%M:%SZ");
    let gta = if include_get_task_allow {
        "<key>get-task-allow</key><true/>"
    } else {
        ""
    };
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Name</key><string>{name}</string>
  <key>CreationDate</key><date>{created}</date>
  <key>ExpirationDate</key><date>{expires}</date>
  <key>Entitlements</key>
  <dict>
    <key>application-identifier</key><string>{team_id}.{app_id}</string>
    <key>com.apple.developer.team-identifier</key><string>{team_id}</string>
    {gta}
  </dict>
</dict>
</plist>"#
    );
    let mut wrapped = b"CMS-HEADER-MOCK".to_vec();
    wrapped.extend_from_slice(xml.as_bytes());
    wrapped.extend_from_slice(b"CMS-FOOTER-MOCK");
    fs::write(path, wrapped).unwrap();
}

fn write_info_plist(dir: &Path, entries: &[(&str, &str)]) {
    fs::create_dir_all(dir).unwrap();
    let mut dict = plist::Dictionary::new();
    for (k, v) in entries {
        dict.insert((*k).to_string(), plist::Value::String((*v).to_string()));
    }
    plist_util::write_plist_dict(&dir.join("Info.plist"), &dict).unwrap();
}

fn build_sample_app(app_dir: &Path, bundle_id: &str, with_nested: bool) {
    write_info_plist(
        app_dir,
        &[
            ("CFBundleExecutable", "SampleApp"),
            ("CFBundleIdentifier", bundle_id),
            ("CFBundleDisplayName", "Sample Original"),
            ("CFBundleShortVersionString", "1.0.0"),
            ("CFBundleVersion", "1"),
            ("CFBundleResourceSpecification", "ResourceRules.plist"),
        ],
    );
    fs::write(app_dir.join("SampleApp"), build_minimal_arm64_macho(true)).unwrap();
    fs::write(app_dir.join("icon.png"), b"\x89PNG\r\n\x1a\nfake").unwrap();

    if with_nested {
        // Standalone dylib
        fs::write(
            app_dir.join("libhelper.dylib"),
            build_minimal_arm64_macho(false),
        )
        .unwrap();

        // Nested framework
        let fw_dir = app_dir.join("Frameworks/DemoKit.framework");
        write_info_plist(
            &fw_dir,
            &[
                ("CFBundleExecutable", "DemoKit"),
                ("CFBundleIdentifier", "com.example.demokit"),
            ],
        );
        fs::write(fw_dir.join("DemoKit"), build_minimal_arm64_macho(false)).unwrap();

        // Nested plugin appex with WatchKit keys
        let appex_dir = app_dir.join("PlugIns/ShareExt.appex");
        fs::create_dir_all(&appex_dir).unwrap();
        let mut ext_dict = plist::Dictionary::new();
        ext_dict.insert(
            "CFBundleExecutable".into(),
            plist::Value::String("ShareExt".into()),
        );
        ext_dict.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(format!("{bundle_id}.ShareExt")),
        );
        ext_dict.insert(
            "WKCompanionAppBundleIdentifier".into(),
            plist::Value::String(bundle_id.into()),
        );
        let mut attrs = plist::Dictionary::new();
        attrs.insert(
            "WKAppBundleIdentifier".into(),
            plist::Value::String(format!("{bundle_id}.watchkitapp")),
        );
        let mut ns_ext = plist::Dictionary::new();
        ns_ext.insert(
            "NSExtensionAttributes".into(),
            plist::Value::Dictionary(attrs),
        );
        ns_ext.insert(
            "NSExtensionPointIdentifier".into(),
            plist::Value::String("com.apple.share-services".into()),
        );
        ext_dict.insert("NSExtension".into(), plist::Value::Dictionary(ns_ext));
        plist_util::write_plist_dict(&appex_dir.join("Info.plist"), &ext_dict).unwrap();
        fs::write(appex_dir.join("ShareExt"), build_minimal_arm64_macho(true)).unwrap();

        // Nested .egg zip archive containing a Mach-O dylib
        let egg_src = app_dir.join("_egg_tmp");
        fs::create_dir_all(&egg_src).unwrap();
        fs::write(egg_src.join("plugin.so"), build_minimal_arm64_macho(false)).unwrap();
        create_zip_from_dir(&egg_src, &app_dir.join("extras.egg"), 6).unwrap();
        fs::remove_dir_all(&egg_src).unwrap();
    }
}

fn build_sample_ipa(tmp: &Path, bundle_id: &str, with_nested: bool) -> std::path::PathBuf {
    let stage = tmp.join("ipa_stage");
    let app_dir = stage.join("Payload/SampleApp.app");
    build_sample_app(&app_dir, bundle_id, with_nested);
    let ipa = tmp.join("input.ipa");
    create_zip_from_dir(&stage, &ipa, 6).unwrap();
    ipa
}

#[test]
fn provisioning_profile_parsing_and_mutation() {
    let dir = TempDir::new().unwrap();
    let wildcard_path = dir.path().join("wild.mobileprovision");
    write_test_profile(
        &wildcard_path,
        "Wild Profile",
        "TEAM123456",
        "com.example.*",
        30,
        true,
    );

    let mut profile = ProvisioningProfile::from_file(&wildcard_path).unwrap();
    assert_eq!(profile.name, "Wild Profile");
    assert_eq!(profile.team_id, "TEAM123456");
    assert_eq!(profile.app_id, "com.example.*");
    assert!(profile.is_wildcard());
    assert!(!profile.is_expired());
    assert!(profile.remove_get_task_allow());
    assert!(!profile.remove_get_task_allow());

    profile.update_true_app_id("com.example.renamed").unwrap();
    let xml = String::from_utf8(profile.entitlements_xml().unwrap()).unwrap();
    assert!(xml.contains("TEAM123456.com.example.renamed"));
    assert!(!xml.contains("get-task-allow"));

    let expired_path = dir.path().join("expired.mobileprovision");
    write_test_profile(
        &expired_path,
        "Old",
        "TEAM123456",
        "com.example.old",
        -5,
        false,
    );
    let exp = ProvisioningProfile::from_file(&expired_path).unwrap();
    assert!(exp.is_expired());
    assert!(!exp.is_wildcard());
}

#[test]
fn certificate_loading_and_inspection_pem_and_p12() {
    let dir = TempDir::new().unwrap();
    let (cert_path, key_path) = generate_test_pem_identity(dir.path());

    let pem_creds = load_credentials(&CertificateSource::Pem {
        cert_path: cert_path.clone(),
        key_path: key_path.clone(),
    })
    .unwrap()
    .unwrap();
    let info = inspect_certificate(&pem_creds, Some(cert_path.clone()));
    assert_eq!(info.common_name.as_deref(), Some("Test iOS Developer"));
    assert_eq!(info.team_id.as_deref(), Some("TEAM123456"));
    assert!(!info.is_expired);

    let p12_path = dir.path().join("dev.p12");
    if maybe_export_p12(&cert_path, &key_path, &p12_path, "testpass") {
        let p12_creds = load_credentials(&CertificateSource::Pkcs12 {
            path: p12_path.clone(),
            password: "testpass".into(),
        })
        .unwrap()
        .unwrap();
        let p12_info = inspect_certificate(&p12_creds, Some(p12_path));
        assert_eq!(p12_info.common_name.as_deref(), Some("Test iOS Developer"));
        assert_eq!(p12_info.team_id.as_deref(), Some("TEAM123456"));
    }
}

#[test]
fn sign_ipa_end_to_end_rewrites_metadata_and_verifies() {
    let dir = TempDir::new().unwrap();
    let (cert_path, key_path) = generate_test_pem_identity(dir.path());
    let profile_path = dir.path().join("dev.mobileprovision");
    write_test_profile(
        &profile_path,
        "Dev Wild",
        "TEAM123456",
        "com.example.*",
        30,
        true,
    );

    let input_ipa = build_sample_ipa(dir.path(), "com.example.original", false);
    let output_ipa = dir.path().join("signed.ipa");

    let mut opts = SigningOptions::with_defaults(
        input_ipa.display().to_string(),
        output_ipa.clone(),
        CertificateSource::Pem {
            cert_path,
            key_path,
        },
    );
    opts.provisioning_profile = Some(profile_path);
    opts.new_app_id = Some("com.example.rebrand".into());
    opts.new_display_name = Some("Rebranded App".into());
    opts.new_short_version = Some("2.3.4".into());
    opts.new_version = Some("99".into());
    opts.skip_get_task_allow = true;

    let report = sign_app(&opts, |_| {}).unwrap();
    assert!(report.verified);
    assert_eq!(report.signed_bundles, vec!["SampleApp.app".to_string()]);
    assert!(output_ipa.is_file());

    let verify = verify_path(&output_ipa).unwrap();
    assert!(verify.valid);
    assert_eq!(verify.code_resources_present, Some(true));
    assert_eq!(verify.binaries.len(), 1);
    assert!(verify.binaries[0].signed);
    assert_eq!(verify.binaries[0].hashes_match, Some(true));
    assert!(verify.binaries[0].cms_present);

    let check_dir = dir.path().join("unzipped");
    extract_zip_to(&output_ipa, &check_dir).unwrap();
    let app = check_dir.join("Payload/SampleApp.app");
    assert!(app.join("_CodeSignature/CodeResources").is_file());
    assert!(app.join("embedded.mobileprovision").is_file());
    let plist_dict = plist_util::read_plist_dict(&app.join("Info.plist")).unwrap();
    assert_eq!(
        plist_dict
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string()),
        Some("com.example.rebrand")
    );
    assert_eq!(
        plist_dict
            .get("CFBundleDisplayName")
            .and_then(|v| v.as_string()),
        Some("Rebranded App")
    );
    assert_eq!(
        plist_dict
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("2.3.4")
    );
    assert_eq!(
        plist_dict
            .get("CFBundleVersion")
            .and_then(|v| v.as_string()),
        Some("99")
    );
    assert!(!plist_dict.contains_key("CFBundleResourceSpecification"));
}

#[test]
fn non_wildcard_profile_rejects_mismatched_app_id() {
    let dir = TempDir::new().unwrap();
    let (cert_path, key_path) = generate_test_pem_identity(dir.path());
    let profile_path = dir.path().join("exact.mobileprovision");
    write_test_profile(
        &profile_path,
        "Exact",
        "TEAM123456",
        "com.example.exact",
        30,
        false,
    );

    let input_ipa = build_sample_ipa(dir.path(), "com.example.exact", false);
    let mut opts = SigningOptions::with_defaults(
        input_ipa.display().to_string(),
        dir.path().join("out.ipa"),
        CertificateSource::Pem {
            cert_path,
            key_path,
        },
    );
    opts.provisioning_profile = Some(profile_path);
    opts.new_app_id = Some("com.example.different".into());

    let err = sign_app(&opts, |_| {}).unwrap_err();
    assert!(err.to_string().contains("only allows 'com.example.exact'"));
}

#[test]
fn custom_entitlements_override_and_nested_plugins_and_egg() {
    let dir = TempDir::new().unwrap();
    let (cert_path, key_path) = generate_test_pem_identity(dir.path());
    let profile_path = dir.path().join("wild.mobileprovision");
    write_test_profile(
        &profile_path,
        "Wild",
        "TEAM123456",
        "com.example.*",
        30,
        true,
    );

    let custom_ent = dir.path().join("custom.plist");
    fs::write(
        &custom_ent,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>application-identifier</key><string>TEAM123456.com.example.custom</string>
  <key>com.apple.security.app-sandbox</key><true/>
</dict></plist>"#,
    )
    .unwrap();

    let input_ipa = build_sample_ipa(dir.path(), "com.example.orig", true);
    let out_update = dir.path().join("updated_plugins.ipa");
    let mut opts = SigningOptions::with_defaults(
        input_ipa.display().to_string(),
        out_update.clone(),
        CertificateSource::Pem {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        },
    );
    opts.provisioning_profile = Some(profile_path.clone());
    opts.custom_entitlements = Some(custom_ent);
    opts.new_app_id = Some("com.example.custom".into());
    opts.ignore_plugins = false;

    let report = sign_app(&opts, |_| {}).unwrap();
    assert!(report.signed_binaries >= 4); // dylib + framework + appex + egg + main app

    let extracted = dir.path().join("ext_updated");
    extract_zip_to(&out_update, &extracted).unwrap();
    let appex_plist = plist_util::read_plist_dict(
        &extracted.join("Payload/SampleApp.app/PlugIns/ShareExt.appex/Info.plist"),
    )
    .unwrap();
    assert_eq!(
        appex_plist
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string()),
        Some("com.example.custom.ShareExt")
    );
    assert_eq!(
        appex_plist
            .get("WKCompanionAppBundleIdentifier")
            .and_then(|v| v.as_string()),
        Some("com.example.custom")
    );
    let wk_id = appex_plist
        .get("NSExtension")
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("NSExtensionAttributes"))
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("WKAppBundleIdentifier"))
        .and_then(|v| v.as_string());
    assert_eq!(wk_id, Some("com.example.custom.watchkitapp"));

    // Verify egg inner binary was signed
    let egg_out = dir.path().join("egg_check");
    extract_zip_to(
        &extracted.join("Payload/SampleApp.app/extras.egg"),
        &egg_out,
    )
    .unwrap();
    let egg_verify = verify_path(&egg_out.join("plugin.so")).unwrap();
    assert!(egg_verify.valid);

    // Repeat with ignore_plugins = true
    let out_ignored = dir.path().join("ignored_plugins.ipa");
    let mut opts_ign = SigningOptions::with_defaults(
        input_ipa.display().to_string(),
        out_ignored.clone(),
        CertificateSource::Pem {
            cert_path,
            key_path,
        },
    );
    opts_ign.provisioning_profile = Some(profile_path);
    opts_ign.new_app_id = Some("com.example.custom".into());
    opts_ign.ignore_plugins = true;
    sign_app(&opts_ign, |_| {}).unwrap();

    let ext_ign = dir.path().join("ext_ignored");
    extract_zip_to(&out_ignored, &ext_ign).unwrap();
    let appex_ign = plist_util::read_plist_dict(
        &ext_ign.join("Payload/SampleApp.app/PlugIns/ShareExt.appex/Info.plist"),
    )
    .unwrap();
    assert_eq!(
        appex_ign
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string()),
        Some("com.example.orig.ShareExt")
    );
}

#[test]
fn supports_app_xcarchive_appex_deb_and_adhoc() {
    let dir = TempDir::new().unwrap();
    let (cert_path, key_path) = generate_test_pem_identity(dir.path());

    // 1. .app -> .ipa (ad-hoc)
    let app_dir = dir.path().join("MyApp.app");
    build_sample_app(&app_dir, "com.example.adhoc", false);
    let adhoc_ipa = dir.path().join("adhoc.ipa");
    let adhoc_opts = SigningOptions::with_defaults(
        app_dir.display().to_string(),
        adhoc_ipa.clone(),
        CertificateSource::AdHoc,
    );
    let rep = sign_app(&adhoc_opts, |_| {}).unwrap();
    assert!(rep.verified);
    let ver = verify_path(&adhoc_ipa).unwrap();
    assert!(ver.valid);
    assert!(!ver.binaries[0].cms_present);

    // 2. .xcarchive -> .ipa
    let archive_dir = dir.path().join("Demo.xcarchive");
    build_sample_app(
        &archive_dir.join("Products/Applications/Demo.app"),
        "com.example.archive",
        false,
    );
    let archive_ipa = dir.path().join("archive.ipa");
    let archive_opts = SigningOptions::with_defaults(
        archive_dir.display().to_string(),
        archive_ipa.clone(),
        CertificateSource::Pem {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        },
    );
    sign_app(&archive_opts, |_| {}).unwrap();
    assert!(verify_path(&archive_ipa).unwrap().valid);

    // 3. .appex -> .appex
    let appex_in = dir.path().join("Ext.appex");
    build_sample_app(&appex_in, "com.example.ext", false);
    let appex_out = dir.path().join("ExtSigned.appex");
    let appex_opts = SigningOptions::with_defaults(
        appex_in.display().to_string(),
        appex_out.clone(),
        CertificateSource::Pem {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        },
    );
    sign_app(&appex_opts, |_| {}).unwrap();
    assert!(verify_path(&appex_out).unwrap().valid);

    // 4. .deb (ar + data.tar.gz) -> .ipa
    let deb_root = dir.path().join("deb_root");
    build_sample_app(
        &deb_root.join("Applications/DebApp.app"),
        "com.example.deb",
        false,
    );
    let data_tgz = dir.path().join("data.tar.gz");
    {
        let gz = GzEncoder::new(File::create(&data_tgz).unwrap(), Compression::default());
        let mut tar_builder = tar::Builder::new(gz);
        tar_builder
            .append_dir_all("Applications", deb_root.join("Applications"))
            .unwrap();
        tar_builder.finish().unwrap();
    }
    let deb_path = dir.path().join("sample.deb");
    {
        let mut ar_builder = ar::Builder::new(File::create(&deb_path).unwrap());
        let mut debian_binary = &b"2.0\n"[..];
        let mut hdr = ar::Header::new(b"debian-binary".to_vec(), debian_binary.len() as u64);
        hdr.set_mode(0o644);
        ar_builder.append(&hdr, &mut debian_binary).unwrap();
        let mut f = File::open(&data_tgz).unwrap();
        ar_builder.append_file(b"data.tar.gz", &mut f).unwrap();
    }
    let deb_ipa = dir.path().join("deb.ipa");
    let deb_opts = SigningOptions::with_defaults(
        deb_path.display().to_string(),
        deb_ipa.clone(),
        CertificateSource::Pem {
            cert_path,
            key_path,
        },
    );
    sign_app(&deb_opts, |_| {}).unwrap();
    assert!(verify_path(&deb_ipa).unwrap().valid);
}

#[test]
fn cli_help_inspect_sign_and_verify() {
    let bin = env!("CARGO_BIN_EXE_ios-app-signer");
    let dir = TempDir::new().unwrap();
    let (cert_path, key_path) = generate_test_pem_identity(dir.path());
    let profile_path = dir.path().join("cli.mobileprovision");
    write_test_profile(
        &profile_path,
        "CLI Profile",
        "TEAM123456",
        "com.example.*",
        30,
        false,
    );
    let input_ipa = build_sample_ipa(dir.path(), "com.example.cli", false);
    let output_ipa = dir.path().join("cli-signed.ipa");

    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());

    let inspect = Command::new(bin)
        .args(["inspect", profile_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let prof_json: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    assert_eq!(prof_json["name"], "CLI Profile");

    let sign = Command::new(bin)
        .args([
            "sign",
            input_ipa.to_str().unwrap(),
            "-o",
            output_ipa.to_str().unwrap(),
            "--cert",
            cert_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "-m",
            profile_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        sign.status.success(),
        "{}",
        String::from_utf8_lossy(&sign.stderr)
    );
    let sign_json: serde_json::Value = serde_json::from_slice(&sign.stdout).unwrap();
    assert_eq!(sign_json["verified"], true);

    let verify = Command::new(bin)
        .args(["verify", output_ipa.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify_json["valid"], true);
}
