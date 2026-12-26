//! Native Windows single-instance guard using a Named Mutex + auto-reset Named Event.
//!
//! When a second instance is launched (even if the first instance is minimized to the
//! system tray), the second instance signals the wake event and exits immediately,
//! causing the primary instance to restore and focus its main window.

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
        INFINITE,
    };

    const MUTEX_NAME: &str = "Local\\RustDNS_SingleInstance_Mutex_v1";
    const WAKE_EVENT_NAME: &str = "Local\\RustDNS_WakeWindow_Event_v1";

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub struct SingleInstanceGuard {
        mutex_handle: HANDLE,
        event_handle: HANDLE,
    }

    unsafe impl Send for SingleInstanceGuard {}
    unsafe impl Sync for SingleInstanceGuard {}

    impl SingleInstanceGuard {
        pub fn try_acquire_or_wake() -> Option<Self> {
            // Both the updater and UAC relaunch spawn before the old event loop exits.
            use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
            if let Some(pid) = std::env::args_os().nth(1).and_then(|arg| {
                arg.to_str()?
                    .strip_prefix("--wait-parent=")?
                    .parse::<u32>()
                    .ok()
            }) {
                unsafe {
                    let parent = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
                    if !parent.is_null() {
                        WaitForSingleObject(parent, 15000);
                        CloseHandle(parent);
                    }
                }
            }
            let mutex_w = to_wide_null(MUTEX_NAME);
            let event_w = to_wide_null(WAKE_EVENT_NAME);

            unsafe {
                let mutex = CreateMutexW(std::ptr::null(), 0, mutex_w.as_ptr());
                if mutex.is_null() {
                    // Fail open so we never block app startup on unexpected Win32 error
                    return Some(Self {
                        mutex_handle: std::ptr::null_mut(),
                        event_handle: std::ptr::null_mut(),
                    });
                }

                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let evt = OpenEventW(EVENT_MODIFY_STATE, 0, event_w.as_ptr());
                    if !evt.is_null() {
                        let _ = SetEvent(evt);
                        CloseHandle(evt);
                    }
                    CloseHandle(mutex);
                    return None;
                }

                // Auto-reset, initially non-signaled event for waking the primary window
                let event = CreateEventW(std::ptr::null(), 0, 0, event_w.as_ptr());
                Some(Self {
                    mutex_handle: mutex,
                    event_handle: event,
                })
            }
        }

        pub fn spawn_wake_listener<F>(&self, on_wake: F)
        where
            F: Fn() + Send + 'static,
        {
            if self.event_handle.is_null() {
                return;
            }
            let raw = self.event_handle as usize;
            std::thread::spawn(move || {
                let handle = raw as HANDLE;
                loop {
                    let res = unsafe { WaitForSingleObject(handle, INFINITE) };
                    if res != 0 {
                        break;
                    }
                    on_wake();
                }
            });
        }
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.event_handle.is_null() {
                    CloseHandle(self.event_handle);
                }
                if !self.mutex_handle.is_null() {
                    CloseHandle(self.mutex_handle);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub struct SingleInstanceGuard;

    impl SingleInstanceGuard {
        pub fn try_acquire_or_wake() -> Option<Self> {
            Some(Self)
        }
        pub fn spawn_wake_listener<F>(&self, _on_wake: F)
        where
            F: Fn() + Send + 'static,
        {
        }
    }
}

pub use imp::SingleInstanceGuard;
