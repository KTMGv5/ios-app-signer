use crate::error::{Result, SignerError};
use ar::Archive as ArArchive;
use bzip2_rs::DecoderReader as BzDecoder;
use flate2::read::GzDecoder;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use tar::Archive as TarArchive;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const PRECOMPRESSED_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "heic", "heif", "mp3", "m4a", "aac", "mp4", "mov", "m4v",
    "car", "zip", "gz", "bz2", "xz", "zst",
];

fn is_precompressed(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| PRECOMPRESSED_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Validate that a relative archive entry path cannot escape `dest_dir`.
fn sanitize_relative_path(raw: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SignerError::Archive(format!(
                    "Unsafe path inside archive: {}",
                    raw.display()
                )));
            }
        }
    }
    Ok(clean)
}

/// Extract a ZIP archive safely into `dest_dir`, preserving Unix permissions and symlinks.
pub fn extract_zip_to(zip_path: &Path, dest_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_dir)?;
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let Some(enclosed) = entry.enclosed_name().map(|p| p.to_path_buf()) else {
            return Err(SignerError::Archive(format!(
                "Unsafe path in ZIP archive: {}",
                entry.name()
            )));
        };
        let clean = sanitize_relative_path(&enclosed)?;
        if clean.as_os_str().is_empty() {
            continue;
        }
        let out_path = dest_dir.join(&clean);

        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
            if let Some(mode) = entry.unix_mode() {
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o7777));
            }
        } else if entry.is_symlink() {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if out_path.exists() || fs::symlink_metadata(&out_path).is_ok() {
                let _ = fs::remove_file(&out_path);
            }
            let mut target = String::new();
            entry.read_to_string(&mut target)?;
            symlink(&target, &out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = File::create(&out_path)?;
            io::copy(&mut entry, &mut out_file)?;
            if let Some(mode) = entry.unix_mode() {
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o7777));
            }
        }
    }
    Ok(())
}

/// Create a ZIP archive from the contents of `src_dir` (`.ipa` or `.egg`).
pub fn create_zip_from_dir(
    src_dir: &Path,
    output_path: &Path,
    compression_level: u32,
) -> Result<()> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let level = compression_level.min(9);
    let file = File::create(output_path)?;
    let mut writer = ZipWriter::new(BufWriter::new(file));

    let mut entries: Vec<PathBuf> = WalkDir::new(src_dir)
        .min_depth(1)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .map(|e| e.into_path())
        .collect();
    entries.sort();

    for path in entries {
        let rel = path
            .strip_prefix(src_dir)
            .map_err(|e| SignerError::Archive(format!("Path strip failed: {e}")))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let meta = fs::symlink_metadata(&path)?;
        let mode = meta.permissions().mode();

        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)?;
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .unix_permissions(mode)
                .last_modified_time(zip::DateTime::default());
            writer.add_symlink(rel_str, target.to_string_lossy(), opts)?;
        } else if meta.is_dir() {
            let dir_name = if rel_str.ends_with('/') {
                rel_str
            } else {
                format!("{rel_str}/")
            };
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .unix_permissions(mode)
                .last_modified_time(zip::DateTime::default());
            writer.add_directory(dir_name, opts)?;
        } else if meta.is_file() {
            let use_stored = level == 0 || is_precompressed(&path);
            let opts = if use_stored {
                SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .unix_permissions(mode)
                    .last_modified_time(zip::DateTime::default())
            } else {
                SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Deflated)
                    .compression_level(Some(i64::from(level)))
                    .unix_permissions(mode)
                    .last_modified_time(zip::DateTime::default())
            };
            writer.start_file(rel_str, opts)?;
            let mut f = File::open(&path)?;
            io::copy(&mut f, &mut writer)?;
        }
    }

    writer.finish()?;
    Ok(())
}

/// Extract a Debian `.deb` archive and move `Applications/` or `var/mobile/Applications/`
/// into `payload_dir`.
pub fn extract_deb_to_payload(deb_path: &Path, temp_dir: &Path, payload_dir: &Path) -> Result<()> {
    let deb_extract = temp_dir.join("deb");
    fs::create_dir_all(&deb_extract)?;

    let file = File::open(deb_path)?;
    let mut ar_archive = ArArchive::new(BufReader::new(file));

    let mut data_entry_name: Option<String> = None;
    let mut data_entry_path: Option<PathBuf> = None;

    while let Some(entry_result) = ar_archive.next_entry() {
        let mut entry = entry_result
            .map_err(|e| SignerError::Archive(format!("Invalid .deb ar entry: {e}")))?;
        let raw_name = String::from_utf8_lossy(entry.header().identifier()).to_string();
        let name = raw_name
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_string();

        if matches!(
            name.as_str(),
            "data.tar"
                | "data.tar.gz"
                | "data.tar.bz2"
                | "data.tar.lzma"
                | "data.tar.xz"
                | "data.tar.zst"
        ) {
            let out_path = deb_extract.join(&name);
            let mut out = File::create(&out_path)?;
            io::copy(&mut entry, &mut out)?;
            data_entry_name = Some(name);
            data_entry_path = Some(out_path);
            break;
        }
    }

    let (name, data_path) = match (data_entry_name, data_entry_path) {
        (Some(n), Some(p)) => (n, p),
        _ => {
            return Err(SignerError::Archive(
                "No supported data.tar* member found inside .deb archive".into(),
            ));
        }
    };

    let data_root = deb_extract.join("root");
    fs::create_dir_all(&data_root)?;
    unpack_data_tar(&name, &data_path, &data_root)?;

    let candidates = [
        data_root.join("Applications"),
        data_root.join("var/mobile/Applications"),
    ];
    let source = candidates.iter().find(|p| p.is_dir()).ok_or_else(|| {
        SignerError::Archive(
            "No Applications/ or var/mobile/Applications/ directory found in .deb".into(),
        )
    })?;

    if payload_dir.exists() {
        fs::remove_dir_all(payload_dir)?;
    }
    copy_dir_recursive(source, payload_dir)?;
    Ok(())
}

fn unpack_data_tar(name: &str, data_path: &Path, dest: &Path) -> Result<()> {
    let file = File::open(data_path)?;
    let reader = BufReader::new(file);

    match name {
        "data.tar" => unpack_tar_safely(reader, dest),
        "data.tar.gz" => unpack_tar_safely(GzDecoder::new(reader), dest),
        "data.tar.bz2" => unpack_tar_safely(BzDecoder::new(reader), dest),
        "data.tar.zst" => {
            let decoder = zstd::stream::read::Decoder::new(reader)
                .map_err(|e| SignerError::Archive(format!("zstd decode error: {e}")))?;
            unpack_tar_safely(decoder, dest)
        }
        "data.tar.xz" => {
            let mut buf_reader = reader;
            let mut tar_bytes = Vec::new();
            lzma_rs::xz_decompress(&mut buf_reader, &mut tar_bytes)
                .map_err(|e| SignerError::Archive(format!("xz decode error: {e}")))?;
            unpack_tar_safely(io::Cursor::new(tar_bytes), dest)
        }
        "data.tar.lzma" => {
            let mut buf_reader = reader;
            let mut tar_bytes = Vec::new();
            lzma_rs::lzma_decompress(&mut buf_reader, &mut tar_bytes)
                .map_err(|e| SignerError::Archive(format!("lzma decode error: {e}")))?;
            unpack_tar_safely(io::Cursor::new(tar_bytes), dest)
        }
        other => Err(SignerError::Archive(format!(
            "Unsupported .deb data archive format: {other}"
        ))),
    }
}

fn unpack_tar_safely<R: Read>(reader: R, dest: &Path) -> Result<()> {
    let mut archive = TarArchive::new(reader);
    for entry_result in archive
        .entries()
        .map_err(|e| SignerError::Archive(format!("Invalid tar archive: {e}")))?
    {
        let mut entry =
            entry_result.map_err(|e| SignerError::Archive(format!("Invalid tar entry: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| SignerError::Archive(format!("Invalid tar entry path: {e}")))?
            .into_owned();
        let clean = sanitize_relative_path(&raw_path)?;
        if clean.as_os_str().is_empty() {
            continue;
        }
        let target = dest.join(&clean);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        entry
            .unpack(&target)
            .map_err(|e| SignerError::Archive(format!("Failed to unpack tar entry: {e}")))?;
    }
    Ok(())
}

/// Recursively copy a directory tree while preserving Unix permissions and symlinks.
pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    if !src.is_dir() {
        return Err(SignerError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Source directory not found: {}", src.display()),
        )));
    }
    fs::create_dir_all(dst)?;

    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let mode = meta.permissions().mode();

        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            if dst_path.exists() || fs::symlink_metadata(&dst_path).is_ok() {
                let _ = fs::remove_file(&dst_path);
            }
            symlink(link_target, &dst_path)?;
        } else if meta.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)?;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode & 0o7777));
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path)?;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode & 0o7777));
        }
    }
    Ok(())
}

/// Download a remote `.ipa` or `.deb` over HTTP/HTTPS with streaming progress updates.
pub fn download_url_to<F>(url: &str, dest_path: &Path, mut progress_cb: F) -> Result<()>
where
    F: FnMut(u64, Option<u64>),
{
    let mut response = ureq::get(url)
        .call()
        .map_err(|e| SignerError::Http(format!("Failed to download '{url}': {e}")))?;

    let total = response
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());

    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut reader = response.body_mut().as_reader();
    let mut out = BufWriter::new(File::create(dest_path)?);
    let mut buf = [0u8; 32 * 1024];
    let mut downloaded = 0u64;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
        downloaded += n as u64;
        progress_cb(downloaded, total);
    }
    out.flush()?;
    Ok(())
}
