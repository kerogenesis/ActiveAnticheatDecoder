//! Output-path construction, plus the small date helper for the output folder.

use obfstr::obfstr;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, IoAction, Result};
use crate::format::manifest;

/// Days-to-civil-date per Howard Hinnant's algorithm
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    #[allow(clippy::cast_sign_loss)]
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

fn utc_date_stamp() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_secs() as i64)
        .unwrap_or(0);
    let (year, month, day) = civil_from_days(seconds / 86_400);
    format!("{day:02}_{month:02}_{year:04}")
}

pub fn executable_directory() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from(obfstr!(".")))
}

/// Excel-style letter increment
fn increment_letters(current: &str) -> String {
    let mut bytes: Vec<u8> = current.bytes().collect();
    let mut carry = true;
    for byte in bytes.iter_mut().rev() {
        if *byte == b'Z' {
            *byte = b'A';
        } else {
            *byte += 1;
            carry = false;
            break;
        }
    }
    if carry {
        bytes.insert(0, b'A');
    }
    String::from_utf8(bytes).unwrap_or_else(|_| obfstr!("A").to_owned())
}

fn next_available_project_path(parent: &Path, project: &str, date: &str) -> PathBuf {
    let mut suffix = String::from("A");
    loop {
        let candidate = parent.join(format!("{project}{suffix}_{date}"));
        if !candidate.exists() {
            return candidate;
        }
        suffix = increment_letters(&suffix);
    }
}

pub fn new_run_output_dir() -> PathBuf {
    let mut root = executable_directory();
    root.push(obfstr!("clean_files"));
    let date = utc_date_stamp();
    next_available_project_path(&root, obfstr!("Project"), &date)
}

pub fn relative_display(path: &Path, base: &Path) -> String {
    let trimmed = path.strip_prefix(base).unwrap_or(path);
    trimmed.display().to_string()
}

pub fn mirrored_output_path(root: &Path, source: &Path, output_dir: &Path) -> PathBuf {
    match source.strip_prefix(root) {
        Ok(rel) => output_dir.join(rel),
        Err(_) => match source.file_name() {
            Some(name) => output_dir.join(name),
            None => output_dir.to_path_buf(),
        },
    }
}

pub fn manifest_output_path(
    root: &Path,
    source: &Path,
    output_dir: &Path,
    suffix: &str,
) -> PathBuf {
    // A foreign source must stay in the run folder: joining an absolute path
    // replaces the base and would write next to the input instead.
    let Ok(rel) = source.strip_prefix(root) else {
        return output_dir.join(hash_manifest_name(source, suffix));
    };
    let mut destination = output_dir.join(rel);
    destination.set_file_name(hash_manifest_name(source, suffix));
    destination
}

pub fn hash_manifest_name(source: &Path, suffix: &str) -> String {
    let stem = source
        .file_stem()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| obfstr!("output").to_owned());
    format!("{stem}{suffix}")
}

pub fn is_hash_manifest_path(path: &Path) -> bool {
    path.file_name()
        .map(|value| manifest::is_hash_manifest_name(&value.to_string_lossy()))
        .unwrap_or(false)
}

pub fn write_output(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|source| Error::io(IoAction::CreateDir, parent, source))?;
    }
    fs::write(path, bytes).map_err(|source| Error::io(IoAction::Write, path, source))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_from_days_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn output_path_mirrors_relative_layout() {
        let root = Path::new("/client");
        let source = Path::new("/client/system/armorgrp.dat");
        let out = Path::new("/out");
        assert_eq!(
            mirrored_output_path(root, source, out),
            PathBuf::from("/out/system/armorgrp.dat")
        );
        assert_eq!(
            manifest_output_path(root, source, out, "_clean.txt"),
            PathBuf::from("/out/system/armorgrp_clean.txt")
        );
    }

    #[test]
    fn foreign_paths_cannot_escape_the_output_root() {
        let root = Path::new("/client");
        let out = Path::new("/out");
        let foreign = mirrored_output_path(root, Path::new("/elsewhere/evil.u"), out);
        assert_eq!(foreign, PathBuf::from("/out/evil.u"));
        assert!(!foreign.to_string_lossy().contains("elsewhere"));
        let manifest =
            manifest_output_path(root, Path::new("/elsewhere/ft_1.dat"), out, "_clean.txt");
        assert_eq!(manifest, PathBuf::from("/out/ft_1_clean.txt"));
        assert!(!manifest.to_string_lossy().contains("elsewhere"));
    }

    #[test]
    fn files_sharing_a_stem_do_not_collide() {
        let root = Path::new("/client");
        let out = Path::new("/out");
        let unreal = mirrored_output_path(root, Path::new("/client/system/interface.u"), out);
        let xdat = mirrored_output_path(root, Path::new("/client/system/interface.xdat"), out);
        assert_eq!(unreal, PathBuf::from("/out/system/interface.u"));
        assert_eq!(xdat, PathBuf::from("/out/system/interface.xdat"));
        assert_ne!(unreal, xdat);
    }

    #[test]
    fn relative_paths_are_trimmed_to_the_root() {
        let root = Path::new("/client");
        let source = Path::new("/client/system/armorgrp.dat");
        assert_eq!(relative_display(source, root), "system/armorgrp.dat");
    }

    #[test]
    fn single_hash_manifest_file_is_routed_by_name() {
        assert!(manifest::is_hash_manifest_name("ft_12.dat"));
        assert!(!manifest::is_hash_manifest_name("armorgrp.dat"));
        assert!(is_hash_manifest_path(Path::new("D:/downloads/FT_1223859.dat")));
        assert!(!is_hash_manifest_path(Path::new("D:/client/system/armorgrp.dat")));
    }

    #[test]
    fn hash_manifest_name_keeps_stem_and_suffix() {
        let name = hash_manifest_name(Path::new("D:/downloads/ft_1223859.dat"), "_clean.txt");
        assert_eq!(name, "ft_1223859_clean.txt");
    }

    #[test]
    fn letters_increment_excel_style() {
        assert_eq!(increment_letters("A"), "B");
        assert_eq!(increment_letters("Z"), "AA");
        assert_eq!(increment_letters("AZ"), "BA");
        assert_eq!(increment_letters("ZZ"), "AAA");
    }

    #[test]
    fn taken_folder_bumps_the_letter_suffix() {
        let parent = std::env::temp_dir().join("aac-decoder-output-test");
        fs::create_dir_all(&parent).unwrap();
        let first = next_available_project_path(&parent, "Project", "01_01_2025");
        assert!(first.ends_with("ProjectA_01_01_2025"));
        fs::create_dir_all(&first).unwrap();
        let second = next_available_project_path(&parent, "Project", "01_01_2025");
        assert!(second.ends_with("ProjectB_01_01_2025"));
        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn civil_from_days_handles_leap_day_and_year_rollover() {
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(19_783), (2024, 3, 1));
        assert_eq!(civil_from_days(20_088), (2024, 12, 31));
        assert_eq!(civil_from_days(20_089), (2025, 1, 1));
    }

    #[test]
    fn hash_manifest_name_without_a_stem_uses_output() {
        assert_eq!(hash_manifest_name(Path::new("/"), "_clean.txt"), "output_clean.txt");
    }

    #[test]
    fn write_output_creates_parents_and_overwrites() {
        let dir = std::env::temp_dir().join(format!(
            "aac-decoder-write-output-{}-{}",
            std::process::id(),
            line!()
        ));
        let path = dir.join("nested").join("deeper").join("out.txt");
        write_output(&path, b"first").expect("first write");
        write_output(&path, b"second").expect("overwrite");
        assert_eq!(fs::read(&path).expect("read back"), b"second");
        let _ = fs::remove_dir_all(&dir);
    }
}
