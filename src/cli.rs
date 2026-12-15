//! Command-line path classification.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::storage::output;

#[derive(Default)]
pub struct CliPaths {
    pub directories: Vec<PathBuf>,
    pub dropped_files: Vec<PathBuf>,
    pub missing_paths: Vec<PathBuf>,
}

impl CliPaths {
    /// True when every dropped path is a hash manifest and nothing else was passed.
    pub fn only_hash_manifests(&self) -> bool {
        !self.dropped_files.is_empty()
            && self.directories.is_empty()
            && self.missing_paths.is_empty()
            && self.dropped_files.iter().all(|path| output::is_hash_manifest_path(path))
    }
}

pub fn split_cli_paths(arguments: Vec<PathBuf>) -> CliPaths {
    let mut paths = CliPaths::default();
    let mut seen_files = HashSet::new();
    for path in arguments {
        if path.is_dir() {
            paths.directories.push(path);
        } else if path.is_file() {
            // One input spelled twice must not look like two colliding outputs.
            if seen_files.insert(source_key(&path)) {
                paths.dropped_files.push(path);
            }
        } else {
            paths.missing_paths.push(path);
        }
    }
    paths
}

/// Canonical, case-folded source key, so `.\ft_1.dat` and `C:\x\ft_1.dat` are one file.
fn source_key(path: &Path) -> String {
    std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_lowercase()
}

/// Lowercase, slash-normalized client-dir key for dedup on Windows.
pub fn normalize_client_dir_key(client_dir: &str) -> String {
    client_dir.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("aac-decoder-cli-{}-{name}", std::process::id()))
    }

    #[test]
    fn splits_dirs_dropped_and_missing() {
        let dir = scratch_dir("split");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).expect("scratch dir");
        std::fs::write(dir.join("sub").join("f.dat"), b"x").expect("scratch file");
        let missing = dir.join("nope");
        let split =
            split_cli_paths(vec![dir.join("sub"), dir.join("sub").join("f.dat"), missing.clone()]);
        assert_eq!(split.directories, vec![dir.join("sub")]);
        assert_eq!(split.dropped_files, vec![dir.join("sub").join("f.dat")]);
        assert_eq!(split.missing_paths, vec![missing]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_same_dropped_file_spelled_twice_is_kept_once() {
        let dir = scratch_dir("dedup");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let file = dir.join("ft_1.dat");
        std::fs::write(&file, b"x").expect("scratch file");
        let split =
            split_cli_paths(vec![file.clone(), file.clone(), dir.join(".").join("ft_1.dat")]);
        assert_eq!(split.dropped_files, vec![file]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_key_ignores_case_and_separators() {
        let forward = normalize_client_dir_key("C:/Games/Lineage2/");
        let back = normalize_client_dir_key(r"c:\games\lineage2");
        assert_eq!(forward, back);
    }

    #[test]
    fn only_hash_manifests_requires_every_path_to_match() {
        let manifests = CliPaths {
            dropped_files: vec![PathBuf::from("D:/downloads/ft_1.dat")],
            ..CliPaths::default()
        };
        assert!(manifests.only_hash_manifests());

        let mixed = CliPaths {
            dropped_files: vec![
                PathBuf::from("D:/downloads/ft_1.dat"),
                PathBuf::from("D:/downloads/armorgrp.dat"),
            ],
            ..CliPaths::default()
        };
        assert!(!mixed.only_hash_manifests());

        let with_folder = CliPaths {
            directories: vec![PathBuf::from("D:/client")],
            dropped_files: manifests.dropped_files.clone(),
            ..CliPaths::default()
        };
        assert!(!with_folder.only_hash_manifests());
        assert!(!CliPaths::default().only_hash_manifests());
    }
}
