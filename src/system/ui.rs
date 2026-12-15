//! Native "browse for folder" dialog, for the double-click case.
//!
//! The modern `IFileOpenDialog` (no `MAX_PATH` cap) is tried first; any
//! technical failure falls back to the legacy `SHBrowseForFolderW` dialog.
//! windows-sys ships no COM interfaces, so the modern dialog is driven
//! through its raw vtable.

use obfstr::obfstr;
use std::path::PathBuf;

enum FolderPick {
    Chosen(PathBuf),
    Cancelled,
    Failed,
}

/// Balances every successful `CoInitialize(Ex)`, including `S_FALSE`.
mod com {
    use windows_sys::Win32::Foundation::S_OK;
    use windows_sys::core::HRESULT;

    const S_FALSE: HRESULT = 1;

    pub struct Apartment;

    impl Apartment {
        pub fn adopt(result: HRESULT) -> Option<Self> {
            (result == S_OK || result == S_FALSE).then_some(Self)
        }
    }

    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: only built after a successful init on this thread.
            unsafe { windows_sys::Win32::System::Com::CoUninitialize() };
        }
    }
}

mod modern_dialog {
    use super::FolderPick;
    use crate::system::winutil::to_wide;
    use std::ffi::{OsString, c_void};
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{HWND, S_OK};
    use windows_sys::Win32::System::Com::{
        CLSCTX_ALL, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    };
    use windows_sys::core::{GUID, HRESULT, PCWSTR, PWSTR};

    const CLSID_FILE_OPEN_DIALOG: GUID = GUID {
        data1: 0xDC1C_5A9C,
        data2: 0xE88A,
        data3: 0x4DDE,
        data4: [0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7],
    };
    const IID_IFILE_OPEN_DIALOG: GUID = GUID {
        data1: 0xD57C_7288,
        data2: 0xD4AD,
        data3: 0x4768,
        data4: [0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60],
    };

    const HRESULT_CANCELLED: HRESULT = 0x8007_04C7_u32 as HRESULT;
    const FOS_PICKFOLDERS: u32 = 0x20;
    const FOS_FORCEFILESYSTEM: u32 = 0x40;
    const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

    // Absolute vtable slots: IUnknown(0-2), IModalWindow::Show(3),
    // IFileDialog::SetOptions(9)/SetTitle(17)/GetResult(20).
    const VT_RELEASE: usize = 2;
    const VT_SHOW: usize = 3;
    const VT_SET_OPTIONS: usize = 9;
    const VT_SET_TITLE: usize = 17;
    const VT_GET_RESULT: usize = 20;
    // IShellItem::GetDisplayName(5), after its own IUnknown(0-2).
    const VT_GET_DISPLAY_NAME: usize = 5;

    /// # Safety
    /// `this` must be a live COM interface pointer and `index` a slot of its vtable.
    unsafe fn vtable_entry(this: *mut c_void, index: usize) -> *const c_void {
        // SAFETY: a COM object starts with its vtable pointer; `index` is a constant from above.
        unsafe {
            let vtbl = *(this as *const *const *const c_void);
            *vtbl.add(index)
        }
    }

    /// # Safety
    /// `this` must be a live COM interface pointer that the caller stops using.
    unsafe fn release(this: *mut c_void) {
        // SAFETY: IUnknown::Release is slot 2 and takes the interface pointer.
        unsafe {
            let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_entry(this, VT_RELEASE));
            release(this);
        }
    }

    /// # Safety
    /// `ptr` must point to a NUL-terminated UTF-16 string the caller may read.
    unsafe fn wide_len(ptr: PWSTR) -> usize {
        let mut len = 0;
        // SAFETY: the string is terminated, so the reads stay inside it.
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
        }
        len
    }

    pub fn pick_folder(title: &str) -> FolderPick {
        // SAFETY: a null reserved pointer is the documented argument for this call.
        let init = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
        let Some(_apartment) = super::com::Apartment::adopt(init) else {
            // Wrong threading model (or COM down): let the legacy dialog try.
            return FolderPick::Failed;
        };
        // SAFETY: the thread sits in the COM apartment `_apartment` keeps balanced.
        unsafe { pick_folder_inner(title) }
    }

    /// # Safety
    /// The calling thread must have COM initialized in a single-threaded apartment.
    unsafe fn pick_folder_inner(title: &str) -> FolderPick {
        let mut dialog: *mut c_void = std::ptr::null_mut();
        // SAFETY: the CLSID/IID pair below is IFileOpenDialog; `dialog` receives it.
        let hr = unsafe {
            CoCreateInstance(
                &CLSID_FILE_OPEN_DIALOG,
                std::ptr::null_mut(),
                CLSCTX_ALL,
                &IID_IFILE_OPEN_DIALOG,
                &mut dialog,
            )
        };
        if hr != S_OK || dialog.is_null() {
            return FolderPick::Failed;
        }

        let failed = |dialog: *mut c_void| {
            // SAFETY: every caller passes the interface it owns at that point.
            unsafe {
                release(dialog);
            }
            FolderPick::Failed
        };

        // SAFETY: slot 9 of the object just created is IFileDialog::SetOptions.
        let set_options: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT =
            unsafe { std::mem::transmute(vtable_entry(dialog, VT_SET_OPTIONS)) };
        // SAFETY: `dialog` is live and the flags are plain constants.
        if unsafe { set_options(dialog, FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM) } != S_OK {
            return failed(dialog);
        }

        let wide_title = to_wide(title);
        // SAFETY: slot 17 is IFileDialog::SetTitle.
        let set_title: unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT =
            unsafe { std::mem::transmute(vtable_entry(dialog, VT_SET_TITLE)) };
        // SAFETY: `wide_title` is NUL-terminated and outlives the call.
        unsafe {
            set_title(dialog, wide_title.as_ptr());
        }

        // SAFETY: slot 3 is IModalWindow::Show.
        let show: unsafe extern "system" fn(*mut c_void, HWND) -> HRESULT =
            unsafe { std::mem::transmute(vtable_entry(dialog, VT_SHOW)) };
        // SAFETY: `dialog` is live; a null owner window is allowed.
        let hr = unsafe { show(dialog, std::ptr::null_mut()) };
        if hr == HRESULT_CANCELLED {
            // SAFETY: the cancel path still owns the dialog interface.
            unsafe {
                release(dialog);
            }
            return FolderPick::Cancelled;
        }
        if hr != S_OK {
            return failed(dialog);
        }

        // SAFETY: slot 20 is IFileDialog::GetResult.
        let get_result: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT =
            unsafe { std::mem::transmute(vtable_entry(dialog, VT_GET_RESULT)) };
        let mut item: *mut c_void = std::ptr::null_mut();
        // SAFETY: `dialog` is live and `item` receives the chosen shell item.
        if unsafe { get_result(dialog, &mut item) } != S_OK || item.is_null() {
            return failed(dialog);
        }
        // SAFETY: the dialog is done once the item is taken.
        unsafe {
            release(dialog);
        }

        // SAFETY: slot 5 of the shell item is IShellItem::GetDisplayName.
        let get_name: unsafe extern "system" fn(*mut c_void, u32, *mut PWSTR) -> HRESULT =
            unsafe { std::mem::transmute(vtable_entry(item, VT_GET_DISPLAY_NAME)) };
        let mut raw: PWSTR = std::ptr::null_mut();
        // SAFETY: `item` is live and `raw` receives a shell-allocated string.
        if unsafe { get_name(item, SIGDN_FILESYSPATH, &mut raw) } != S_OK || raw.is_null() {
            // SAFETY: the item is still owned on this path.
            unsafe {
                release(item);
            }
            return FolderPick::Failed;
        }
        // SAFETY: `raw` is a NUL-terminated shell string freed exactly once here,
        // and `item` is released after its last use.
        let path = unsafe {
            let text = OsString::from_wide(std::slice::from_raw_parts(raw, wide_len(raw)));
            CoTaskMemFree(raw.cast());
            release(item);
            PathBuf::from(text)
        };
        FolderPick::Chosen(path)
    }
}

mod legacy_dialog {
    use super::FolderPick;
    use crate::system::winutil::to_wide;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::MAX_PATH;
    use windows_sys::Win32::System::Com::{CoInitialize, CoTaskMemFree};
    use windows_sys::Win32::UI::Shell::{
        BIF_EDITBOX, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW, SHBrowseForFolderW,
        SHGetPathFromIDListW,
    };

    pub fn pick_folder(title: &str) -> FolderPick {
        let wide_title = to_wide(title);
        let mut display = [0u16; MAX_PATH as usize];
        let info = BROWSEINFOW {
            hwndOwner: std::ptr::null_mut(),
            pidlRoot: std::ptr::null_mut(),
            pszDisplayName: display.as_mut_ptr(),
            lpszTitle: wide_title.as_ptr(),
            ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_EDITBOX,
            lpfn: None,
            lParam: 0,
            iImage: 0,
        };
        // SAFETY: a null reserved pointer is the documented argument for this call.
        let init = unsafe { CoInitialize(std::ptr::null()) };
        let _apartment = super::com::Apartment::adopt(init);
        // SAFETY: `info` points at live buffers for the duration of the modal call.
        let pidl = unsafe { SHBrowseForFolderW(&info) };
        if pidl.is_null() {
            return FolderPick::Cancelled;
        }
        let mut buffer = [0u16; MAX_PATH as usize];
        // SAFETY: `pidl` is a valid id list and `buffer` holds MAX_PATH units.
        let ok = unsafe { SHGetPathFromIDListW(pidl, buffer.as_mut_ptr()) };
        // SAFETY: `pidl` was allocated by the shell and is freed exactly once here.
        unsafe { CoTaskMemFree(pidl.cast()) };
        if ok == 0 {
            return FolderPick::Failed;
        }
        let length = buffer.iter().position(|value| *value == 0).unwrap_or(0);
        let text = OsString::from_wide(&buffer[..length]);
        FolderPick::Chosen(PathBuf::from(text))
    }
}

pub fn choose_client_root() -> Option<PathBuf> {
    let title = obfstr!("Select the Lineage 2 client folder").to_owned();
    match modern_dialog::pick_folder(&title) {
        FolderPick::Chosen(path) => Some(path),
        FolderPick::Cancelled => None,
        // The legacy dialog is still capped at MAX_PATH, but it beats no
        // dialog at all when COM is unavailable.
        FolderPick::Failed => match legacy_dialog::pick_folder(&title) {
            FolderPick::Chosen(path) => Some(path),
            FolderPick::Cancelled | FolderPick::Failed => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::com::Apartment;
    use std::mem::ManuallyDrop;
    use windows_sys::Win32::Foundation::S_OK;
    use windows_sys::core::HRESULT;

    const S_FALSE: HRESULT = 1;
    const E_FAIL: HRESULT = 0x8000_4005_u32 as HRESULT;

    #[test]
    fn com_guard_accepts_both_success_codes() {
        // ManuallyDrop keeps CoUninitialize out of the test process.
        let _ok = ManuallyDrop::new(Apartment::adopt(S_OK).expect("S_OK is a success"));
        let _already = ManuallyDrop::new(Apartment::adopt(S_FALSE).expect("S_FALSE is a success"));
        assert!(Apartment::adopt(E_FAIL).is_none());
    }
}
