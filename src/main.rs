//! Decryptor for ActiveAnticheatCrypt files.

#![cfg_attr(not(test), windows_subsystem = "windows")]

use obfstr::obfstr;
use std::collections::HashSet;
use std::env;
use std::path::PathBuf;

use decoder::cli::{normalize_client_dir_key, split_cli_paths};
use decoder::client::resolve_from_nested_path;
use decoder::run;
use decoder::system::{elevation, term, ui};

fn main() {
    let arguments: Vec<PathBuf> = env::args_os().skip(1).map(PathBuf::from).collect();
    if arguments.is_empty() {
        if !elevation::require_elevation() {
            return;
        }
        let Some(root) = ui::choose_client_root() else {
            return;
        };
        term::ensure_console();
        run::banner();
        if root.is_dir() {
            run::run_scan(&root);
        } else {
            term::error_line(&format!("{} {}", obfstr!("not a folder:"), root.display()));
        }
        run::wait_before_exit(true);
        return;
    }

    let paths = split_cli_paths(arguments);
    if paths.only_hash_manifests() {
        run::run_hash_manifest_files(&paths.dropped_files);
        run::wait_before_exit(true);
        return;
    }
    // Only client-folder scans need elevation
    if !paths.directories.is_empty() && !elevation::require_elevation() {
        return;
    }
    term::ensure_console();
    run::banner();
    for path in &paths.missing_paths {
        term::error_line(&format!("{} {}", obfstr!("path not found:"), path.display()));
    }
    if !paths.dropped_files.is_empty() {
        run::run_dropped_files(&paths.dropped_files);
    }

    let mut seen_roots: HashSet<String> = HashSet::new();
    for directory in &paths.directories {
        let Some(layout) = resolve_from_nested_path(directory) else {
            term::error_line(&format!(
                "{} {}",
                obfstr!("not a client folder:"),
                directory.display()
            ));
            continue;
        };
        // Windows paths are case-insensitive; dedup one client once.
        let key = normalize_client_dir_key(layout.client_dir.as_str());
        if seen_roots.insert(key) {
            run::run_scan(layout.client_dir.as_std_path());
        }
    }
    run::wait_before_exit(true);
}
