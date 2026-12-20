use crate::error::Result;
use std::fs;
use std::path::Path;

pub fn read_plist_dict(path: &Path) -> Result<plist::Dictionary> {
    let data = fs::read(path)?;
    let value: plist::Value = plist::from_bytes(&data)?;
    value.into_dictionary().ok_or_else(|| {
        crate::error::SignerError::Validation(format!(
            "Plist '{}' root is not a dictionary",
            path.display()
        ))
    })
}

pub fn write_plist_dict(path: &Path, dict: &plist::Dictionary) -> Result<()> {
    let mut buf = Vec::new();
    plist::to_writer_xml(&mut buf, &plist::Value::Dictionary(dict.clone()))?;
    fs::write(path, buf)?;
    Ok(())
}

pub fn get_string_key(path: &Path, key: &str) -> Result<Option<String>> {
    let dict = read_plist_dict(path)?;
    Ok(dict
        .get(key)
        .and_then(|v| v.as_string())
        .map(|s| s.to_string()))
}

pub fn set_string_key(path: &Path, key: &str, value: &str) -> Result<()> {
    let mut dict = read_plist_dict(path)?;
    dict.insert(key.to_string(), plist::Value::String(value.to_string()));
    write_plist_dict(path, &dict)
}

pub fn delete_key(path: &Path, key: &str) -> Result<bool> {
    let mut dict = read_plist_dict(path)?;
    let removed = dict.remove(key).is_some();
    if removed {
        write_plist_dict(path, &dict)?;
    }
    Ok(removed)
}

/// Update `NSExtension.NSExtensionAttributes.WKAppBundleIdentifier` when present,
/// matching the WatchKit extension fix in `AppSigner/MainView.swift`.
pub fn update_watchkit_extension_id(
    appex_plist: &Path,
    old_app_id: &str,
    new_app_id: &str,
) -> Result<bool> {
    let mut dict = read_plist_dict(appex_plist)?;
    let mut updated = false;
    if let Some(ext) = dict
        .get_mut("NSExtension")
        .and_then(|v| v.as_dictionary_mut())
    {
        if let Some(attrs) = ext
            .get_mut("NSExtensionAttributes")
            .and_then(|v| v.as_dictionary_mut())
        {
            if let Some(wk_id) = attrs
                .get("WKAppBundleIdentifier")
                .and_then(|v| v.as_string())
                .map(|s| s.to_string())
            {
                let replaced = wk_id.replace(old_app_id, new_app_id);
                if replaced != wk_id {
                    attrs.insert(
                        "WKAppBundleIdentifier".to_string(),
                        plist::Value::String(replaced),
                    );
                    updated = true;
                }
            }
        }
    }
    if updated {
        write_plist_dict(appex_plist, &dict)?;
    }
    Ok(updated)
}
