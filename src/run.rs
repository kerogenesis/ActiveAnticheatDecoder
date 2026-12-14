use obfstr::obfstr;
use rayon::prelude::*;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::mpsc::channel;
use std::time::Duration;

use crate::capture::acquire::{KeyOrigin, load_or_capture_key};
use crate::client::{config, resolve_from_client_dir};
use crate::error::{Error, IoAction, Result};
use crate::format::{aac, manifest, pipeline};
use crate::storage::{cache, output, read_aac_header, scan};
use crate::system::term;

const CAPTURE_TIMEOUT: Duration = Duration::from_secs(60);

/// The proxy DLL, embedded at build time (see `build.rs`).
const PROXY_DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/aa_proxy.dll"));

#[derive(Default)]
struct BatchResult {
    decrypted_paths: Vec<PathBuf>,
    failures: Vec<(PathBuf, Error)>,
}

type DecryptOutcome = (PathBuf, String, Result<(PathBuf, bool)>);
type OrderedOutcome<T> = (usize, T);
type DroppedOutcome = (PathBuf, String, Result<PathBuf>);

fn drain_ordered<T>(
    count: usize,
    rx: &std::sync::mpsc::Receiver<(usize, T)>,
    mut emit_in_order: impl FnMut(usize, usize, T),
) {
    let mut pending: BTreeMap<usize, T> = BTreeMap::new();
    let mut next = 0usize;
    while next < count {
        let Ok((idx, item)) = rx.recv() else {
            break;
        };
        pending.insert(idx, item);
        while let Some(item) = pending.remove(&next) {
            emit_in_order(next + 1, count, item);
            next += 1;
        }
    }
}

fn display_file_name(path: &Path) -> String {
    path.file_name()
        .map(|file_name| file_name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

fn summarize_batch(outcome: &BatchResult) -> String {
    let total = outcome.decrypted_paths.len() + outcome.failures.len();
    if total == 1 {
        if outcome.failures.is_empty() {
            let name = display_file_name(&outcome.decrypted_paths[0]);
            return format!("{name} decrypted");
        }
        let name = display_file_name(&outcome.failures[0].0);
        if outcome.failures[0].1.is_key_mismatch() {
            return format!("{name} failed ({})", failure_detail(outcome));
        }
        return format!("{name} failed");
    }
    if total == 2 && outcome.decrypted_paths.len() == 1 && outcome.failures.len() == 1 {
        let ok_name = display_file_name(&outcome.decrypted_paths[0]);
        let fail_name = display_file_name(&outcome.failures[0].0);
        if outcome.failures[0].1.is_key_mismatch() {
            return format!(
                "{ok_name} decrypted, {fail_name} failed ({})",
                failure_detail(outcome)
            );
        }
        return format!("{ok_name} decrypted, {fail_name} failed");
    }
    if outcome.failures.is_empty() {
        return format!("all {} files decrypted", outcome.decrypted_paths.len());
    }
    format!(
        "{} decrypted, {} failed ({})",
        outcome.decrypted_paths.len(),
        outcome.failures.len(),
        failure_detail(outcome),
    )
}

fn report_outcome(outcome: &BatchResult, output_root: &Path) {
    println!();
    term::result_line(obfstr!("Result:"), &summarize_batch(outcome));
    if !outcome.decrypted_paths.is_empty() {
        term::result_line(obfstr!("Clean files:"), &output_root.display().to_string());
    }
}

fn failure_detail(outcome: &BatchResult) -> String {
    let mut key_files = Vec::new();
    let mut other_files = Vec::new();
    for (path, error) in &outcome.failures {
        if error.is_key_mismatch() {
            key_files.push(display_file_name(path));
        } else {
            other_files.push(display_file_name(path));
        }
    }
    let mut parts = Vec::new();
    if !key_files.is_empty() {
        parts.push(format!(
            "looks like we're missing the right key in memory for these files: {}",
            key_files.join(", ")
        ));
    }
    if !other_files.is_empty() {
        parts.push(other_files.join(", "));
    }
    parts.join("; ")
}

fn decrypt_all_containers(
    files: &[scan::FoundContainer],
    rsa_profile: &aac::RsaProfile,
    root: &Path,
    output_root: &Path,
    auto_decode_gamekit: bool,
) -> BatchResult {
    let (tx, rx) = channel::<OrderedOutcome<DecryptOutcome>>();
    std::thread::scope(|s| {
        s.spawn(|| {
            files.par_iter().enumerate().for_each(|(idx, found)| {
                let source = &found.path;
                let relative_path = output::relative_display(source, root);
                let decoded = fs::read(source)
                    .map_err(|source_err| Error::io(IoAction::Read, source, source_err))
                    .and_then(|bytes| {
                        pipeline::decrypt_aac_file(
                            source,
                            bytes,
                            std::slice::from_ref(rsa_profile),
                            root,
                            output_root,
                            auto_decode_gamekit,
                        )
                    });
                let _ = tx.send((idx, (source.to_path_buf(), relative_path, decoded)));
            });
        });

        let mut outcome = BatchResult::default();
        drain_ordered(
            files.len(),
            &rx,
            |position, total, (source, relative_path, decoded): DecryptOutcome| {
                let (succeeded, label, err_str) = match &decoded {
                    Ok((_, gamekit)) => {
                        let label = if *gamekit {
                            format!("{} {relative_path}", term::gamekit_tag())
                        } else {
                            relative_path
                        };
                        (true, label, None)
                    }
                    Err(error) => {
                        let reason = (!error.is_key_mismatch()).then(|| error.to_string());
                        (false, relative_path, reason)
                    }
                };
                term::print_indexed_result(position, total, &label, succeeded, err_str.as_deref());
                match decoded {
                    Ok((destination, _)) => outcome.decrypted_paths.push(destination),
                    Err(error) => outcome.failures.push((source, error)),
                }
            },
        );
        outcome
    })
}

fn cached_key_failed_all(outcome: &BatchResult, source: KeyOrigin) -> bool {
    source == KeyOrigin::Cached
        && outcome.decrypted_paths.is_empty()
        && !outcome.failures.is_empty()
        && outcome.failures.iter().all(|(_, e)| matches!(e, Error::DecodeAttemptsFailed { .. }))
}

pub fn wait_before_exit(interactive: bool) {
    if interactive && term::owns_console() {
        term::press_any_key(obfstr!("Press any key to exit . . ."));
    }
}

pub fn banner() {
    term::banner();
}

fn resolve_layout_or_report(picked: &Path) -> Option<crate::client::ClientLayout> {
    let layout = resolve_from_client_dir(picked);
    if layout.is_none() {
        term::status_line(obfstr!("+ Client:"), &picked.display().to_string());
        term::error_line(obfstr!("I can't find the client here: expected system\\l2.exe..."));
    }
    layout
}

fn load_key_or_report(
    system_dir: &Path,
    exe_name: &str,
    proxy_dll_names: &[String],
) -> Option<crate::capture::acquire::CapturedKey> {
    match load_or_capture_key(system_dir, exe_name, proxy_dll_names, PROXY_DLL, CAPTURE_TIMEOUT) {
        Ok(captured_key) => Some(captured_key),
        Err(error) => {
            if error.is_elevation_required() {
                term::status_line(
                    obfstr!("+ Status:"),
                    obfstr!("run the program as administrator"),
                );
                crate::system::elevation::show_elevation_required();
            } else {
                term::status_line(obfstr!("+ Status:"), &format!("Key capture failed: {error}"));
            }
            None
        }
    }
}

pub fn run_scan(picked: &Path) {
    let Some(layout) = resolve_layout_or_report(picked) else {
        return;
    };

    let root = layout.client_dir.as_std_path();
    let system_dir = layout.system_dir.as_std_path();

    term::status_line(obfstr!("+ Client:"), &root.display().to_string());

    let decoder_config =
        config::load_decoder_config(&output::executable_directory().join(obfstr!("config.ini")));
    if let Some(warning) = &decoder_config.load_warning {
        term::error_line(&format!("{} {warning}", obfstr!("config error:")));
    }
    let auto_decode_gamekit = layout.is_scryde() && decoder_config.auto_decode_gamekit;

    let Some(acquired) =
        load_key_or_report(system_dir, &layout.exe_name, &decoder_config.proxy_dll_names)
    else {
        return;
    };
    match acquired.source {
        KeyOrigin::Cached => term::status_line(obfstr!("+ Key:"), obfstr!("from cache")),
        KeyOrigin::Captured => {
            term::status_line(obfstr!("+ Key:"), obfstr!("captured live, cached for next run"))
        }
    }

    let Some(scan_result) = scan_tree_or_report(root) else {
        return;
    };

    let output_root = output::new_run_output_dir();

    let outcome = decrypt_with_live_retry(
        &scan_result,
        root,
        &output_root,
        auto_decode_gamekit,
        system_dir,
        &layout.exe_name,
        &decoder_config.proxy_dll_names,
        acquired,
    );

    report_outcome(&outcome, &output_root);
}

fn scan_tree_or_report(root: &Path) -> Option<scan::ScanResult> {
    let mut spinner = term::Spinner::new(obfstr!("scanning tree"));
    let result = scan::scan_tree(root, &mut |examined| spinner.tick_files(examined));
    spinner.finish();
    for error in &result.walk_errors {
        term::error_line(&format!("{} {error}", obfstr!("scan error:")));
    }

    let status =
        format!("scanned {} files ({} targets found)", result.files_examined, result.aac.len());
    term::status_line(obfstr!("+ Status:"), &status);

    if result.aac.is_empty() {
        return None;
    }
    Some(result)
}

#[allow(clippy::too_many_arguments)]
fn decrypt_with_live_retry(
    scan_result: &scan::ScanResult,
    root: &Path,
    output_root: &Path,
    auto_decode_gamekit: bool,
    system_dir: &Path,
    exe_name: &str,
    proxy_dll_names: &[String],
    mut acquired: crate::capture::acquire::CapturedKey,
) -> BatchResult {
    let outcome = decrypt_all_containers(
        &scan_result.aac,
        &acquired.rsa_profile,
        root,
        output_root,
        auto_decode_gamekit,
    );

    if !cached_key_failed_all(&outcome, acquired.source) {
        return outcome;
    }
    term::error_line(obfstr!("Cached key failed for all files — retrying live capture..."));
    cache::invalidate_cache(system_dir, exe_name);
    let Ok(live) =
        load_or_capture_key(system_dir, exe_name, proxy_dll_names, PROXY_DLL, CAPTURE_TIMEOUT)
    else {
        return outcome;
    };
    match live.source {
        KeyOrigin::Cached => term::status_line(obfstr!("+ Key:"), obfstr!("from cache (retry)")),
        KeyOrigin::Captured => {
            term::status_line(obfstr!("+ Key:"), obfstr!("captured live (retry)"))
        }
    }
    acquired = live;
    println!();
    term::section_title(obfstr!("Retrying decoding with live key:"));
    decrypt_all_containers(
        &scan_result.aac,
        &acquired.rsa_profile,
        root,
        output_root,
        auto_decode_gamekit,
    )
}

fn decode_dropped_file(path: &Path, name: &str, output_root: &Path) -> Result<PathBuf> {
    let root = path.parent().unwrap_or(Path::new(""));

    if manifest::is_hash_manifest_name(name) {
        let bytes = fs::read(path).map_err(|source| Error::io(IoAction::Read, path, source))?;
        return pipeline::decrypt_hash_manifest_file(path, bytes, root, output_root);
    }

    let header = read_aac_header(path).map_err(|source| Error::io(IoAction::Read, path, source))?;
    if let Some(header) = header
        && aac::header_is_aac(&header)
    {
        let len =
            fs::metadata(path).map_err(|source| Error::io(IoAction::Read, path, source))?.len();
        if len > aac::PAYLOAD_OFFSET as u64 {
            return Err(Error::DroppedAacNeedsClient);
        }
    }

    Err(Error::NotAacContainer)
}

pub fn run_dropped_files(paths: &[PathBuf]) {
    let output_root = output::new_run_output_dir();
    let suffix = obfstr!("_clean.txt").to_owned();
    let collided = {
        let manifests: Vec<PathBuf> =
            paths.iter().filter(|path| output::is_hash_manifest_path(path)).cloned().collect();
        colliding_hash_manifest_outputs(&manifests, &output_root, &suffix)
    };

    term::status_line(obfstr!("+ Files:"), &format!("{} dropped files", paths.len()));
    println!();
    term::section_title(obfstr!("Decoding:"));

    let (tx, rx) = channel::<OrderedOutcome<DroppedOutcome>>();
    let outcome = std::thread::scope(|s| {
        s.spawn(|| {
            paths.par_iter().enumerate().for_each(|(idx, path)| {
                let name = path
                    .file_name()
                    .map(|value| value.to_string_lossy().into_owned())
                    .unwrap_or_default();

                let decoded = if manifest::is_hash_manifest_name(&name) {
                    let destination = output::manifest_output_path(
                        path.parent().unwrap_or(Path::new("")),
                        path,
                        &output_root,
                        &suffix,
                    );
                    if collided.contains(&output_collision_key(&destination)) {
                        Err(duplicate_output_error(&destination))
                    } else {
                        decode_dropped_file(path, &name, &output_root)
                    }
                } else {
                    decode_dropped_file(path, &name, &output_root)
                };

                let _ = tx.send((idx, (path.to_path_buf(), name, decoded)));
            });
        });

        let mut outcome = BatchResult::default();
        drain_ordered(
            paths.len(),
            &rx,
            |position, total, (path, name, decoded): DroppedOutcome| {
                let succeeded = decoded.is_ok();
                let err_str = decoded.as_ref().err().map(|error| error.to_string());
                term::print_indexed_result(position, total, &name, succeeded, err_str.as_deref());
                match decoded {
                    Ok(destination) => outcome.decrypted_paths.push(destination),
                    Err(error) => outcome.failures.push((path, error)),
                }
            },
        );
        outcome
    });

    report_outcome(&outcome, &output_root);
}

/// Normalized destination key, so case-only names collide like NTFS does.
fn output_collision_key(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\").to_lowercase()
}

fn duplicate_output_error(destination: &Path) -> Error {
    Error::io(
        IoAction::Write,
        destination,
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "another input maps to the same output file",
        ),
    )
}

/// Output paths shared by more than one manifest input.
fn colliding_hash_manifest_outputs(
    paths: &[PathBuf],
    destination_root: &Path,
    suffix: &str,
) -> HashSet<String> {
    if paths.len() < 2 {
        return HashSet::new();
    }
    let mut seen = HashSet::new();
    let mut collided = HashSet::new();
    for path in paths {
        let destination = destination_root.join(output::hash_manifest_name(path, suffix));
        let key = output_collision_key(&destination);
        if !seen.insert(key.clone()) {
            collided.insert(key);
        }
    }
    collided
}

pub fn run_hash_manifest_files(paths: &[PathBuf]) {
    let destination_root = output::executable_directory();
    let failures_mutex = Mutex::new(Vec::new());
    let suffix = obfstr!("_clean.txt").to_owned();
    let collided = colliding_hash_manifest_outputs(paths, &destination_root, &suffix);

    paths.par_iter().for_each(|path| {
        let destination = destination_root.join(output::hash_manifest_name(path, &suffix));
        if collided.contains(&output_collision_key(&destination)) {
            let mut failures_guard = failures_mutex.lock().unwrap_or_else(|e| e.into_inner());
            failures_guard.push((path.clone(), duplicate_output_error(&destination)));
            return;
        }

        let decoded = fs::read(path)
            .map_err(|source| Error::io(IoAction::Read, path, source))
            .and_then(manifest::decrypt_manifest_text)
            .and_then(|text| output::write_output(&destination, text.as_bytes()));

        if let Err(error) = decoded {
            let mut failures_guard = failures_mutex.lock().unwrap_or_else(|e| e.into_inner());
            failures_guard.push((path.clone(), error));
        }
    });

    let failures = failures_mutex.into_inner().unwrap_or_else(|e| e.into_inner());

    if failures.is_empty() {
        return;
    }

    term::ensure_console();
    banner();
    term::error_line(&format!("{} {}", obfstr!("Failed files:"), failures.len()));
    for (path, reason) in &failures {
        println!("    {}", path.display());
        println!("      {reason}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::PerKeyFailure;

    fn key_mismatch_failure(name: &str) -> (PathBuf, Error) {
        (
            PathBuf::from(name),
            Error::DecodeAttemptsFailed {
                failures: vec![PerKeyFailure {
                    key_origin: "cache".to_owned(),
                    error: Error::Pkcs1PaddingInvalid,
                }],
            },
        )
    }

    fn batch_with_failures(failures: Vec<(PathBuf, Error)>) -> BatchResult {
        BatchResult { decrypted_paths: Vec::new(), failures }
    }

    #[test]
    fn detail_explains_key_mismatch_only() {
        let detail =
            failure_detail(&batch_with_failures(vec![key_mismatch_failure("a/Service.u")]));
        assert_eq!(
            detail,
            "looks like we're missing the right key in memory for these files: Service.u"
        );
    }

    #[test]
    fn detail_splits_mixed_failures() {
        let detail = failure_detail(&batch_with_failures(vec![
            key_mismatch_failure("Service.u"),
            (PathBuf::from("Maps/x.unr"), Error::NotAacContainer),
        ]));
        assert!(detail.starts_with("looks like we're missing the right key"), "{detail}");
        assert!(detail.contains("Service.u"), "{detail}");
        assert!(detail.contains("x.unr"), "{detail}");
    }

    #[test]
    fn detail_keeps_plain_names_without_key_mismatch() {
        let detail = failure_detail(&batch_with_failures(vec![(
            PathBuf::from("Maps/x.unr"),
            Error::NotAacContainer,
        )]));
        assert_eq!(detail, "x.unr");
    }

    fn batch_with_successes(names: &[&str]) -> BatchResult {
        BatchResult {
            decrypted_paths: names.iter().map(PathBuf::from).collect(),
            failures: Vec::new(),
        }
    }

    #[test]
    fn single_success_is_reported_by_name() {
        assert_eq!(
            summarize_batch(&batch_with_successes(&["system/Service.u"])),
            "Service.u decrypted"
        );
    }

    #[test]
    fn single_key_mismatch_failure_explains_the_key_problem() {
        let outcome = batch_with_failures(vec![key_mismatch_failure("system/Service.u")]);
        assert_eq!(
            summarize_batch(&outcome),
            "Service.u failed (looks like we're missing the right key in memory for these \
             files: Service.u)"
        );
    }

    #[test]
    fn single_plain_failure_has_no_detail() {
        let outcome =
            batch_with_failures(vec![(PathBuf::from("Maps/x.unr"), Error::NotAacContainer)]);
        assert_eq!(summarize_batch(&outcome), "x.unr failed");
    }

    #[test]
    fn success_and_failure_pair_names_both_files() {
        let mut outcome = batch_with_successes(&["system/Service.u"]);
        outcome.failures = vec![(PathBuf::from("Maps/x.unr"), Error::NotAacContainer)];
        assert_eq!(summarize_batch(&outcome), "Service.u decrypted, x.unr failed");
    }

    #[test]
    fn success_and_key_mismatch_pair_appends_the_detail() {
        let mut outcome = batch_with_successes(&["system/Service.u"]);
        outcome.failures = vec![key_mismatch_failure("Maps/x.unr")];
        assert_eq!(
            summarize_batch(&outcome),
            "Service.u decrypted, x.unr failed (looks like we're missing the right key in \
             memory for these files: x.unr)"
        );
    }

    #[test]
    fn all_successes_report_the_count() {
        assert_eq!(
            summarize_batch(&batch_with_successes(&["a/one.u", "b/two.u"])),
            "all 2 files decrypted"
        );
    }

    #[test]
    fn all_failures_report_the_count_and_detail() {
        let outcome = batch_with_failures(vec![
            key_mismatch_failure("system/Service.u"),
            (PathBuf::from("Maps/x.unr"), Error::NotAacContainer),
        ]);
        assert_eq!(
            summarize_batch(&outcome),
            "0 decrypted, 2 failed (looks like we're missing the right key in memory for these \
             files: Service.u; x.unr)"
        );
    }

    #[test]
    fn plain_failures_list_their_names() {
        let outcome = batch_with_failures(vec![
            (PathBuf::from("Maps/x.unr"), Error::NotAacContainer),
            (PathBuf::from("Maps/y.unr"), Error::NotAacContainer),
        ]);
        assert_eq!(summarize_batch(&outcome), "0 decrypted, 2 failed (x.unr, y.unr)");
    }

    #[test]
    fn same_named_manifests_share_an_output_path() {
        let paths = vec![PathBuf::from("A/ft_1.dat"), PathBuf::from("B/ft_1.dat")];
        let collided = colliding_hash_manifest_outputs(&paths, Path::new("D:/out"), "_clean.txt");
        assert_eq!(collided.len(), 1);
        assert!(collided.contains(&output_collision_key(Path::new("D:/out/ft_1_clean.txt"))));
    }

    #[test]
    fn case_only_manifest_names_collide() {
        let paths = vec![PathBuf::from("A/ft_1.dat"), PathBuf::from("B/FT_1.DAT")];
        let collided = colliding_hash_manifest_outputs(&paths, Path::new("D:/out"), "_clean.txt");
        assert_eq!(collided.len(), 1);
        assert!(collided.contains(&output_collision_key(Path::new("D:/out/ft_1_clean.txt"))));
    }

    #[test]
    fn distinct_manifests_do_not_collide() {
        let paths = vec![PathBuf::from("A/ft_1.dat"), PathBuf::from("B/ft_2.dat")];
        let collided = colliding_hash_manifest_outputs(&paths, Path::new("D:/out"), "_clean.txt");
        assert!(collided.is_empty());
        assert!(
            colliding_hash_manifest_outputs(&paths[..1], Path::new("D:/out"), "_clean.txt")
                .is_empty()
        );
    }

    #[test]
    fn short_magic_file_stays_not_aac() {
        let dir = std::env::temp_dir().join(format!(
            "aac-decoder-short-magic-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("short.u");
        let mut bytes = Vec::with_capacity(aac::PAYLOAD_OFFSET);
        bytes.extend_from_slice(b"ActiveAnticheatCrypt");
        bytes.resize(aac::PAYLOAD_OFFSET, 0);
        fs::write(&path, &bytes).expect("scratch file");
        let error = decode_dropped_file(&path, "short.u", Path::new("out")).unwrap_err();
        assert!(matches!(error, Error::NotAacContainer));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dropped_aac_file_is_detected_from_its_header() {
        let dir = std::env::temp_dir().join(format!(
            "aac-decoder-dropped-aac-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("Service.u");
        let mut bytes = Vec::with_capacity(aac::PAYLOAD_OFFSET + 1);
        bytes.extend_from_slice(b"ActiveAnticheatCrypt");
        bytes.resize(aac::PAYLOAD_OFFSET + 1, 0);
        fs::write(&path, &bytes).expect("scratch file");
        let error = decode_dropped_file(&path, "Service.u", Path::new("out")).unwrap_err();
        assert!(matches!(error, Error::DroppedAacNeedsClient));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
