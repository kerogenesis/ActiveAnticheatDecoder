//! Live RSA key capture.

use obfstr::obfstr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{PIPE_ACCESS_INBOUND, ReadFile};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Environment::SetEnvironmentVariableW;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, PROCESS_INFORMATION, ResumeThread, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::core::BOOL;

use super::{noise, runtime, strings};
use crate::error::{Error, IoAction, Result};
use crate::format::aac;
use crate::system::winutil::{OwnedHandle, to_wide};

const PIPE_IN_BUFFER: u32 = 64 * 1024;
const EXIT_WAIT_MS: u32 = 5_000;
const DELETE_ATTEMPTS: usize = 40;
const DELETE_RETRY: Duration = Duration::from_millis(50);
const TERMINATED_BY_DECODER: u32 = 1;

static PROXY_TO_CLEAN: Mutex<Option<PlantedProxy>> = Mutex::new(None);
static JOB_HANDLE: AtomicUsize = AtomicUsize::new(0);

struct PlantedProxy {
    path: PathBuf,
    backup: Option<PathBuf>,
}

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> BOOL {
    let job = JOB_HANDLE.swap(0, Ordering::SeqCst);
    if job != 0
        && let Some(job) = OwnedHandle::from_raw(job as HANDLE)
    {
        unsafe {
            TerminateJobObject(job.as_raw(), TERMINATED_BY_DECODER);
        }
    }
    if let Some(planted) = take_pending_proxy() {
        remove_proxy(&planted);
    }
    0
}

fn take_pending_proxy() -> Option<PlantedProxy> {
    PROXY_TO_CLEAN.lock().ok()?.take()
}

fn remove_proxy(planted: &PlantedProxy) {
    let mut removed = false;
    for _ in 0..DELETE_ATTEMPTS {
        match std::fs::remove_file(&planted.path) {
            Ok(()) => {
                removed = true;
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                removed = true;
                break;
            }
            Err(_) => thread::sleep(DELETE_RETRY),
        }
    }
    if !removed {
        eprintln!(
            "warn: could not remove the planted proxy {}; delete it by hand",
            planted.path.display()
        );
    }
    if let Some(backup) = &planted.backup {
        for _ in 0..DELETE_ATTEMPTS {
            match std::fs::rename(backup, &planted.path) {
                Ok(()) => return,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) => thread::sleep(DELETE_RETRY),
            }
        }
        eprintln!(
            "warn: could not restore {} from {}; restore it by hand",
            planted.path.display(),
            backup.display()
        );
    }
}

fn now_millis() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|value| value.as_millis()).unwrap_or(0)
}

pub fn capture_key(
    system_dir: &Path,
    exe_name: &str,
    candidates: &[String],
    dll_bytes: &[u8],
    timeout: Duration,
    on_wait: &mut dyn FnMut(),
) -> Result<aac::RsaProfile> {
    if dll_bytes.is_empty() {
        return Err(Error::ProxyDllMissing);
    }
    if !system_dir.is_dir() {
        return Err(Error::NoSystemFolder { path: system_dir.to_path_buf() });
    }
    let client = system_dir.join(exe_name);
    if !client.is_file() {
        return Err(Error::NoClientExe {
            exe: exe_name.to_owned(),
            directory: system_dir.to_path_buf(),
        });
    }
    runtime::pre_capture_gate()?;
    noise::stir(0xC4A7_0011);
    let planted = write_proxy(system_dir, candidates, dll_bytes)?;
    if let Ok(mut guard) = PROXY_TO_CLEAN.lock() {
        *guard = Some(planted);
    }
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
    let result = capture(&client, system_dir, timeout, on_wait);
    if let Some(planted) = take_pending_proxy() {
        remove_proxy(&planted);
    }
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
    }
    result
}

fn write_proxy(system_dir: &Path, candidates: &[String], bytes: &[u8]) -> Result<PlantedProxy> {
    use std::io::Write as _;
    for name in candidates {
        let path = system_dir.join(name);
        let mut file = match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(Error::io(IoAction::Write, &path, source)),
        };
        if let Err(source) = file.write_all(bytes) {
            drop(file);
            remove_partial(&path);
            return Err(Error::io(IoAction::Write, &path, source));
        }
        return Ok(PlantedProxy { path, backup: None });
    }
    replace_first_candidate(system_dir, candidates, bytes)
}

fn remove_partial(path: &Path) {
    if let Err(error) = std::fs::remove_file(path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("warn: could not remove partial proxy {}: {error}", path.display());
    }
}

fn restore_backup(path: &Path, backup: &Path) {
    remove_partial(path);
    if let Err(error) = std::fs::rename(backup, path) {
        eprintln!("warn: could not restore {} from {}: {error}", path.display(), backup.display());
    }
}

fn replace_first_candidate(
    system_dir: &Path,
    candidates: &[String],
    bytes: &[u8],
) -> Result<PlantedProxy> {
    use std::io::Write as _;
    let Some(first) = candidates.first() else {
        return Err(Error::ProxyNamesTaken);
    };
    let path = system_dir.join(first);
    let backup = system_dir.join(format!("_{first}"));
    if backup.exists() {
        if std::fs::read(&path).is_ok_and(|current| current == bytes) {
            std::fs::remove_file(&path)
                .map_err(|source| Error::io(IoAction::Write, &path, source))?;
            std::fs::rename(&backup, &path)
                .map_err(|source| Error::io(IoAction::Write, &path, source))?;
            return write_proxy(system_dir, candidates, bytes);
        }
        return Err(Error::ProxyNamesTaken);
    }
    std::fs::rename(&path, &backup).map_err(|source| Error::io(IoAction::Write, &path, source))?;
    let mut file = match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(file) => file,
        Err(source) => {
            restore_backup(&path, &backup);
            return Err(Error::io(IoAction::Write, &path, source));
        }
    };
    if let Err(source) = file.write_all(bytes) {
        drop(file);
        restore_backup(&path, &backup);
        return Err(Error::io(IoAction::Write, &path, source));
    }
    Ok(PlantedProxy { path, backup: Some(backup) })
}

fn open_capture_pipe() -> Result<(OwnedHandle, Vec<u16>)> {
    let pipe_name = strings::pipe_name(std::process::id(), now_millis());
    let wide_pipe = to_wide(&pipe_name);
    let pipe_raw = unsafe {
        CreateNamedPipeW(
            wide_pipe.as_ptr(),
            PIPE_ACCESS_INBOUND,
            0,
            1,
            0,
            PIPE_IN_BUFFER,
            0,
            std::ptr::null(),
        )
    };
    let pipe = OwnedHandle::from_raw(pipe_raw).ok_or(Error::PipeCreate)?;
    Ok((pipe, wide_pipe))
}

fn spawn_pipe_reader(pipe: OwnedHandle) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        let pipe = pipe;
        let raw = pipe.as_raw();
        let mut data = Vec::new();
        unsafe {
            let connected = ConnectNamedPipe(raw, std::ptr::null_mut());
            if connected != 0 || GetLastError() == ERROR_PIPE_CONNECTED {
                let mut buffer = [0u8; 1024];
                loop {
                    let mut read = 0u32;
                    let ok = ReadFile(
                        raw,
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                        &mut read,
                        std::ptr::null_mut(),
                    );
                    if ok == 0 || read == 0 {
                        break;
                    }
                    data.extend_from_slice(&buffer[..read as usize]);
                    if data.len() > PIPE_IN_BUFFER as usize {
                        break;
                    }
                }
            }
        }
        drop(pipe);
        let _ = tx.send(data);
    });
    rx
}

fn await_key(
    rx: &mpsc::Receiver<Vec<u8>>,
    timeout: Duration,
    on_wait: &mut dyn FnMut(),
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    loop {
        match rx.recv_timeout(Duration::from_millis(150)) {
            Ok(data) => return Some(data),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                on_wait();
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    rx.try_recv().ok()
}

fn terminate_client(process: &OwnedHandle) {
    let job_bits = JOB_HANDLE.swap(0, Ordering::SeqCst);
    let job = if job_bits != 0 { OwnedHandle::from_raw(job_bits as HANDLE) } else { None };
    unsafe {
        if let Some(ref job) = job {
            TerminateJobObject(job.as_raw(), TERMINATED_BY_DECODER);
        }
        TerminateProcess(process.as_raw(), TERMINATED_BY_DECODER);
        WaitForSingleObject(process.as_raw(), EXIT_WAIT_MS);
    }
}

fn capture(
    client: &Path,
    cwd: &Path,
    timeout: Duration,
    on_wait: &mut dyn FnMut(),
) -> Result<aac::RsaProfile> {
    let (pipe, wide_pipe) = open_capture_pipe()?;
    let env_name = to_wide(&strings::pipe_env());
    unsafe {
        SetEnvironmentVariableW(env_name.as_ptr(), wide_pipe.as_ptr());
    }
    let job_raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    let job = OwnedHandle::from_raw(job_raw);
    let job_handle = job.as_ref().map(OwnedHandle::as_raw).unwrap_or(std::ptr::null_mut());
    let (process, main_thread) = match launch_suspended(client, cwd, job_handle) {
        Ok(pair) => pair,
        Err(error) => {
            unsafe {
                SetEnvironmentVariableW(env_name.as_ptr(), std::ptr::null());
            }
            return Err(error);
        }
    };
    unsafe {
        SetEnvironmentVariableW(env_name.as_ptr(), std::ptr::null());
    }
    let job_bits = job.map(OwnedHandle::into_raw).unwrap_or(std::ptr::null_mut()) as usize;
    JOB_HANDLE.store(job_bits, Ordering::SeqCst);
    let rx = spawn_pipe_reader(pipe);
    unsafe {
        ResumeThread(main_thread.as_raw());
    }
    let key_bytes = await_key(&rx, timeout, on_wait);
    terminate_client(&process);
    let key_bytes = key_bytes.filter(|bytes| !bytes.is_empty()).ok_or(Error::CaptureTimeout)?;
    noise::stir((key_bytes.len() as u32) ^ 0xAADE_C0DE);
    let text = String::from_utf8_lossy(&key_bytes);
    aac::parse_rsa_log(&text, obfstr!("client memory"))
}

fn launch_suspended(client: &Path, cwd: &Path, job: HANDLE) -> Result<(OwnedHandle, OwnedHandle)> {
    let application = to_wide(&client.to_string_lossy());
    let mut command_line = to_wide(&format!("\"{}\"", client.to_string_lossy()));
    let directory = to_wide(&cwd.to_string_lossy());
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED,
            std::ptr::null(),
            directory.as_ptr(),
            &startup,
            &mut info,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(Error::ProcessStart { path: client.to_path_buf(), code });
    }
    let process = OwnedHandle::from_raw(info.hProcess)
        .ok_or_else(|| Error::ProcessStart { path: client.to_path_buf(), code: 0 })?;
    let Some(main_thread) = OwnedHandle::from_raw(info.hThread) else {
        return Err(Error::ProcessStart { path: client.to_path_buf(), code: 0 });
    };
    if !job.is_null() && job != INVALID_HANDLE_VALUE {
        let assigned = unsafe { AssignProcessToJobObject(job, process.as_raw()) };
        if assigned == 0 {
            eprintln!(
                "warn: could not attach the client to the cleanup job; child processes may survive the timeout"
            );
        }
    }
    Ok((process, main_thread))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "aa-proxy-{}-{}-{}",
            std::process::id(),
            now_millis(),
            tag
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn proxy_dll_names() -> Vec<String> {
        vec!["ddraw.dll".to_owned(), "d3d9.dll".to_owned(), "xinput1_4.dll".to_owned()]
    }

    #[test]
    fn plants_first_free_name() {
        let dir = scratch_dir("free");
        let planted = write_proxy(&dir, &proxy_dll_names(), b"proxy").expect("plant proxy");
        assert_eq!(planted.path, dir.join("ddraw.dll"));
        assert!(planted.backup.is_none());
        assert_eq!(std::fs::read(&planted.path).expect("read back planted dll"), b"proxy");
        remove_proxy(&planted);
        assert!(!planted.path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn replaces_first_name_with_backup_when_all_taken() {
        let dir = scratch_dir("taken");
        for name in proxy_dll_names() {
            std::fs::write(dir.join(&name), b"original").expect("seed original dll");
        }
        let planted = write_proxy(&dir, &proxy_dll_names(), b"proxy").expect("plant proxy");
        assert_eq!(planted.path, dir.join("ddraw.dll"));
        let backup = planted.backup.clone().expect("backup recorded");
        assert_eq!(backup, dir.join("_ddraw.dll"));
        assert_eq!(std::fs::read(&planted.path).expect("read back planted dll"), b"proxy");
        assert_eq!(std::fs::read(&backup).expect("read back original dll"), b"original");
        remove_proxy(&planted);
        assert_eq!(std::fs::read(&planted.path).expect("read back restored dll"), b"original");
        assert!(!backup.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn heals_own_leftover_from_a_killed_run() {
        let dir = scratch_dir("stale");
        for name in proxy_dll_names() {
            std::fs::write(dir.join(&name), b"original").expect("seed original dll");
        }
        // Simulate the crash window
        std::fs::rename(dir.join("ddraw.dll"), dir.join("_ddraw.dll")).expect("stash");
        std::fs::write(dir.join("ddraw.dll"), b"proxy").expect("leftover");
        let planted = write_proxy(&dir, &proxy_dll_names(), b"proxy").expect("heal leftover proxy");
        assert_eq!(planted.path, dir.join("ddraw.dll"));
        assert_eq!(std::fs::read(&planted.path).expect("read back planted dll"), b"proxy");
        let backup = planted.backup.clone().expect("backup recorded");
        assert_eq!(std::fs::read(&backup).expect("read back original dll"), b"original");
        remove_proxy(&planted);
        assert_eq!(std::fs::read(&planted.path).expect("read back restored dll"), b"original");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_backup_reclaims_the_name_after_a_partial_write() {
        let dir = scratch_dir("restore");
        let path = dir.join("ddraw.dll");
        let backup = dir.join("_ddraw.dll");
        std::fs::write(&path, b"partial").expect("seed partial proxy");
        std::fs::write(&backup, b"original").expect("seed original");
        restore_backup(&path, &backup);
        assert_eq!(std::fs::read(&path).expect("read restored dll"), b"original");
        assert!(!backup.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn foreign_squatter_with_backup_still_errors() {
        let dir = scratch_dir("foreign");
        for name in proxy_dll_names() {
            std::fs::write(dir.join(&name), b"original").expect("seed original dll");
        }
        std::fs::write(dir.join("_ddraw.dll"), b"someone else").expect("seed original dll");
        let Err(Error::ProxyNamesTaken) = write_proxy(&dir, &proxy_dll_names(), b"proxy") else {
            panic!("foreign files must keep ProxyNamesTaken");
        };
        std::fs::remove_dir_all(&dir).ok();
    }
}
