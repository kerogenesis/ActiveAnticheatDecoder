pub mod cache;
pub mod output;
pub mod scan;

use std::path::Path;

pub use output::{
    executable_directory, hash_manifest_name, is_hash_manifest_path, manifest_output_path,
    mirrored_output_path, new_run_output_dir, relative_display, write_output,
};
pub use scan::{FoundContainer, ScanResult, scan_tree};

/// Read the fixed AAC header; `None` means the file is shorter than it.
pub(crate) fn read_aac_header(path: &Path) -> std::io::Result<Option<[u8; 20]>> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut header = [0u8; 20];
    let mut filled = 0;
    while filled < header.len() {
        match file.read(&mut header[filled..]) {
            Ok(0) => return Ok(None),
            Ok(read) => filled += read,
            // Interrupted: retry the read.
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(Some(header))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_read_separates_short_files_from_io_errors() {
        let dir =
            std::env::temp_dir().join(format!("aac-header-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let short = dir.join("short.bin");
        std::fs::write(&short, b"abc").expect("scratch file");
        assert!(read_aac_header(&short).expect("read short file").is_none());
        let full = dir.join("full.bin");
        std::fs::write(&full, [0xAB; 20]).expect("scratch file");
        assert_eq!(read_aac_header(&full).expect("read full file"), Some([0xAB; 20]));
        assert!(read_aac_header(&dir.join("missing.bin")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
