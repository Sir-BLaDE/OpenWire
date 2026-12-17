use std::ffi::c_void;
use std::io::{self, Read, Write};

/// The well-known local pipe name the engine listens on (`IpcTransport.PipeName`).
pub const PIPE_NAME: &str = "OpenWire.Engine";

const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_IO_PENDING: u32 = 997;
const INVALID_HANDLE_VALUE: isize = -1;

#[link(name = "kernel32")]
extern "system" {
    fn CreateEventW(
        attributes: *mut c_void,
        manual_reset: i32,
        initial_state: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn GetOverlappedResult(
        handle: *mut c_void,
        overlapped: *mut c_void,
        transferred: *mut u32,
        wait: i32,
    ) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn ReadFile(
        handle: *mut c_void,
        buffer: *mut u8,
        to_read: u32,
        read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        handle: *mut c_void,
        buffer: *const u8,
        to_write: u32,
        written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn DuplicateHandle(
        source_process: *mut c_void,
        source: *mut c_void,
        target_process: *mut c_void,
        target: *mut *mut c_void,
        desired_access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn GetCurrentProcess() -> *mut c_void;
    fn CreateFileW(
        file_name: *const u16,
        desired_access: u32,
        share_mode: u32,
        security_attributes: *const c_void,
        creation_disposition: u32,
        flags_and_attributes: u32,
        template_file: *mut c_void,
    ) -> *mut c_void;
    fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
    fn GetLastError() -> u32;
}

/// A pipe handle used with overlapped IO. `std::fs::File` aborts on
/// overlapped handles ("operation failed to complete synchronously"), so
/// reads/writes go through Win32 overlapped calls with a per-operation
/// event. Clone duplicates the handle (for the channel's read/write halves).
/// Handles must be created with FILE_FLAG_OVERLAPPED.
#[derive(Debug)]
pub struct PipeIo {
    handle: usize,
}

impl PipeIo {
    pub fn from_raw_handle(handle: usize) -> Self {
        Self { handle }
    }
    pub fn raw_handle(&self) -> usize {
        self.handle
    }
    fn overlapped_op(&self, write: bool, buffer: *mut u8, len: u32) -> io::Result<usize> {
        let handle = self.handle as *mut c_void;
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut overlapped = vec![0u8; 32];
        overlapped[24..32].copy_from_slice(&(event as usize).to_le_bytes());
        let mut transferred: u32 = 0;
        let ok = unsafe {
            if write {
                WriteFile(handle, buffer, len, &mut transferred, overlapped.as_mut_ptr() as *mut c_void)
            } else {
                ReadFile(handle, buffer, len, &mut transferred, overlapped.as_mut_ptr() as *mut c_void)
            }
        };
        let result = if ok != 0 {
            Ok(transferred as usize)
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                let waited = unsafe { WaitForSingleObject(event, u32::MAX) };
                if waited != 0 {
                    Err(io::Error::from_raw_os_error(waited as i32))
                } else {
                    let got = unsafe {
                        GetOverlappedResult(
                            handle,
                            overlapped.as_mut_ptr() as *mut c_void,
                            &mut transferred,
                            0,
                        )
                    };
                    if got != 0 {
                        Ok(transferred as usize)
                    } else {
                        Err(io::Error::last_os_error())
                    }
                }
            } else {
                Err(io::Error::from_raw_os_error(err as i32))
            }
        };
        unsafe {
            CloseHandle(event);
        }
        result
    }
}

impl Read for PipeIo {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.overlapped_op(false, buf.as_mut_ptr(), buf.len() as u32)
    }
}

impl Write for PipeIo {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.overlapped_op(true, buf.as_ptr() as *mut u8, buf.len() as u32)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Clone for PipeIo {
    fn clone(&self) -> Self {
        let mut dup: *mut c_void = std::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                self.handle as *mut c_void,
                GetCurrentProcess(),
                &mut dup,
                0,
                0,
                2, // DUPLICATE_SAME_ACCESS
            )
        };
        assert!(ok != 0 && !dup.is_null(), "DuplicateHandle failed");
        Self { handle: dup as usize }
    }
}

impl Drop for PipeIo {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe {
                CloseHandle(self.handle as *mut c_void);
            }
        }
    }
}

fn pipe_path(name: &str) -> Vec<u16> {
    format!(r"\\.\pipe\{name}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect()
}

/// Connect to a pipe server, waiting up to `timeout_ms` for it to appear.
/// The returned channel uses overlapped handles on both halves.
pub fn connect_pipe_client(
    name: &str,
    timeout_ms: u32,
) -> Result<crate::ipc::IpcChannel<PipeIo>, String> {
    let wide = pipe_path(name);
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
    loop {
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle as isize != INVALID_HANDLE_VALUE {
            let io = PipeIo::from_raw_handle(handle as usize);
            let reader = io.clone();
            return Ok(crate::ipc::IpcChannel::from_halves(reader, io));
        }
        let err = unsafe { GetLastError() };
        if err != ERROR_FILE_NOT_FOUND && err != ERROR_PIPE_BUSY {
            return Err(format!("CreateFileW({name}) failed: error {err}"));
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for pipe {name}"));
        }
        let waited = unsafe { WaitNamedPipeW(wide.as_ptr(), 250) };
        if waited == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_PIPE_BUSY && err != ERROR_FILE_NOT_FOUND {
                return Err(format!("WaitNamedPipeW({name}) failed: error {err}"));
            }
        }
    }
}
