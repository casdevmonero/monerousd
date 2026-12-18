// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

// Build-time only. No wallet data or run-time cache is read here.
use std::{fs, io, path::Path};

#[path = "../../../monerousd-node-zkdag/src/build_inputs.rs"]
mod source;

/// Identify the wallet source directory, including data compiled with
/// include_bytes! and include_str!. This does not identify a release binary,
/// the webview, the node, the toolchain or the selected Cargo features.
pub fn source_id(root: &Path) -> io::Result<(blake3::Hash, usize)> {
    source::tree_id(root, b"monerousd/wallet/src/v1\0", |_| true)
}

/// A site body is an include_bytes! input in its own right. Only the listing
/// needs rewriting when a path changes, including a switch to another checkout.
pub fn write_table(dest: &Path, table: &[u8]) -> io::Result<()> {
    match fs::read(dest) {
        Ok(previous) if previous == table => Ok(()),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => fs::write(dest, table),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn only_source_bytes_and_relative_names_decide_the_stamp() -> io::Result<()> {
        let tmp = std::env::temp_dir().join(format!("musd-wallet-inputs-{}", std::process::id()));
        fs::create_dir(&tmp)?;
        let root = tmp.join("src");
        fs::create_dir(&root)?;
        let path = root.join("lib.rs");
        let stamp = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        fs::write(&path, "fn a(){}")?;
        fs::File::open(&path)?.set_modified(stamp)?;
        let original = source_id(&root)?;
        fs::write(&path, "fn b(){}")?;
        fs::File::open(&path)?.set_modified(stamp)?;
        let edited = source_id(&root)?;
        assert_ne!(original, edited);
        fs::File::open(&path)?.set_modified(stamp + Duration::from_secs(60))?;
        assert_eq!(edited, source_id(&root)?);
        fs::rename(&path, root.join("main.rs"))?;
        let renamed = source_id(&root)?;
        assert_ne!(edited, renamed);
        fs::write(root.join("sample.json"), "0")?;
        let data = source_id(&root)?;
        assert_eq!(data.1, 2);
        fs::write(root.join("sample.json"), "1")?;
        let changed = source_id(&root)?;
        assert_ne!(changed, data);
        let moved = tmp.join("different-folder");
        fs::rename(&root, &moved)?;
        assert_eq!(changed, source_id(&moved)?);
        assert!(source_id(&root).is_err());
        fs::remove_dir_all(tmp)
    }

    #[test]
    fn unchanged_table_preserves_its_timestamp() -> io::Result<()> {
        let tmp = std::env::temp_dir().join(format!("musd-wallet-table-{}", std::process::id()));
        fs::create_dir(&tmp)?;
        let table = tmp.join("app_sites.rs");
        write_table(&table, b"site-one")?;
        let stamp = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        fs::File::open(&table)?.set_modified(stamp)?;
        write_table(&table, b"site-one")?;
        assert_eq!(fs::metadata(&table)?.modified()?, stamp);
        write_table(&table, b"site-two")?;
        assert_eq!(fs::read(&table)?, b"site-two");
        assert!(write_table(&tmp, b"invalid path").is_err());
        fs::remove_dir_all(tmp)
    }
}
