//! Recursive discovery of ActiveAnticheatCrypt containers under a client root.
use crate::format::aac;
use crate::storage::read_aac_header;
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct FoundContainer {
    pub path: PathBuf,
}

#[derive(Debug, Default)]
pub struct ScanResult {
    pub aac: Vec<FoundContainer>,
    pub files_examined: usize,
    pub walk_errors: Vec<String>,
}

pub fn scan_tree(root: &Path, on_progress: &mut dyn FnMut(usize)) -> ScanResult {
    let mut all_files: Vec<(PathBuf, u64)> = Vec::new();
    let mut files_examined = 0usize;
    let mut walk_errors = Vec::new();
    for entry in WalkDir::new(root).max_depth(32).follow_links(false) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                walk_errors.push(error.to_string());
                continue;
            }
        };
        if entry.file_type().is_file() {
            files_examined += 1;
            on_progress(files_examined);
            let size = match entry.metadata() {
                Ok(metadata) => metadata.len(),
                Err(error) => {
                    walk_errors.push(format!("{}: {error}", entry.path().display()));
                    continue;
                }
            };
            all_files.push((entry.path().to_path_buf(), size));
        }
    }

    // parallel header check
    let header_errors = Mutex::new(Vec::new());
    let aac: Vec<FoundContainer> = all_files
        .par_iter()
        .filter_map(|(path, size)| {
            if *size <= aac::PAYLOAD_OFFSET as u64 {
                return None;
            }
            match read_aac_header(path) {
                Ok(Some(header)) if aac::header_is_aac(&header) => {
                    Some(FoundContainer { path: path.clone() })
                }
                Ok(_) => None,
                Err(error) => {
                    let mut errors =
                        header_errors.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                    errors.push(format!("{}: {error}", path.display()));
                    None
                }
            }
        })
        .collect();
    walk_errors.extend(header_errors.into_inner().unwrap_or_else(|poisoned| poisoned.into_inner()));

    ScanResult { aac, files_examined, walk_errors }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_a_container_below_nested_folders_and_counts_every_file() {
        let root =
            std::env::temp_dir().join(format!("aac-scan-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&root);
        let deep = root.join("system").join("nested").join("level");
        std::fs::create_dir_all(&deep).expect("scratch dirs");
        let mut container = Vec::new();
        container.extend_from_slice(b"ActiveAnticheatCrypt");
        container.resize(aac::PAYLOAD_OFFSET + 1, 0);
        std::fs::write(deep.join("Service.u"), &container).expect("container");
        std::fs::write(root.join("tiny.dat"), b"no").expect("short file");
        std::fs::write(root.join("notes.txt"), [0u8; 64]).expect("plain file");

        let mut ticks = 0;
        let result = scan_tree(&root, &mut |_| ticks += 1);

        assert_eq!(result.aac.len(), 1);
        assert!(result.aac[0].path.ends_with("Service.u"), "{:?}", result.aac[0].path);
        assert_eq!(result.files_examined, 3);
        assert_eq!(ticks, 3);
        assert!(result.walk_errors.is_empty(), "{:?}", result.walk_errors);
        let _ = std::fs::remove_dir_all(&root);
    }
}
