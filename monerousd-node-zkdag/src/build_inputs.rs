// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

// Build scripts only. The node and wallet use separate domains and choose
// their own source roots. Delimit every name and payload, including data
// embedded with include_bytes! or include_str!. Never hash file timestamps.
use std::{fs, io, path::Path};

pub fn tree_id(
    root: &Path,
    domain: &[u8],
    include_root: impl Fn(&Path) -> bool,
) -> io::Result<(blake3::Hash, usize)> {
    let mut hash = blake3::Hasher::new();
    hash.update(domain);
    let mut files = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if dir == root && !include_root(&entry.path()) {
                continue;
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported source entry {}", entry.path().display()),
                ));
            }
        }
    }
    files.sort();
    for path in &files {
        let rel = path
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid source path"))?;
        let name = rel.replace(std::path::MAIN_SEPARATOR, "/");
        let bytes = fs::read(path)?;
        for part in [name.as_bytes(), bytes.as_slice()] {
            hash.update(&(part.len() as u64).to_le_bytes());
            hash.update(part);
        }
    }
    Ok((hash.finalize(), files.len()))
}
