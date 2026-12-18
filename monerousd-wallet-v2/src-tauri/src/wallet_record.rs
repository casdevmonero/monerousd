// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
// Shared by the upgrade and native holding journals. Keep the staging suffix
// unchanged so a restart can recover files left by the previous version.

/// Keep the whole filename. Replacing its extension gave the carrier and
/// the carry receipt the same temporary file during a background save.
pub(super) fn sibling(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

/// One stable lock per wallet file. The OS releases it on process exit.
/// A second writer returns immediately so the next scan can retry.
pub(super) fn writer(path: &std::path::Path) -> Result<std::fs::File, String> {
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false)
        .open(sibling(path, ".lock")).map_err(|e| e.to_string())?;
    file.try_lock().map_err(|e| format!("cannot lock the wallet record: {e}"))?;
    Ok(file)
}

/// The caller holds the stable writer lock across read, update and rename.
/// One staging file per destination, including after a crash. As with
/// write_prepared, sync the new file before replacing the previous record.
pub(super) fn replace_locked(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let tmp = sibling(path, ".carry-tmp");
    match std::fs::remove_file(&tmp) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.to_string()),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).map_err(|e| e.to_string())?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::File::open(parent).and_then(|dir| dir.sync_all()).map_err(|e| e.to_string())?;
    }
    Ok(())
}
