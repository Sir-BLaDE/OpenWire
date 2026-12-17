use std::ffi::c_void;
use std::io::{self, Read, Write};

use openwire_core::ipc::IpcChannel;

/// The well-known local pipe name the engine listens on (`IpcTransport.PipeName`).
pub const PIPE_NAME: &str = "OpenWire.Engine";

const PIPE_ACCESS_DUPLEX: u32 = 0x3;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const ERROR_IO_PENDING: u32 = 997;
const PIPE_TYPE_BYTE: u32 = 0;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x8;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_PIPE_CONNECTED: u32 = 535;
const INVALID_HANDLE_VALUE: isize = -1;

#[link(name = "kernel32")]
extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        open_mode: u32,
        pipe_mode: u32,
        max_instances: u32,
        out_buffer_size: u32,
        in_buffer_size: u32,
        default_time_out: u32,
        security_attributes: *const c_void,
    ) -> *mut c_void;
    fn ConnectNamedPipe(handle: *mut c_void, overlapped: *mut c_void) -> i32;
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
}

/// A pipe handle used with overlapped IO. `std::fs::File` aborts on
/// overlapped handles ("operation failed to complete synchronously"), so
/// reads/writes go through Win32 overlapped calls with a per-operation
/// event. Clone duplicates the handle (for the channel's read/write halves).
#[derive(Debug)]
pub struct PipeIo {
    handle: usize,
}

impl PipeIo {
    fn from_raw(handle: *mut c_void) -> Self {
        Self { handle: handle as usize }
    }
    pub fn raw_handle(&self) -> usize {
        self.handle
    }
    fn overlapped_op(
        &self,
        write: bool,
        buffer: *mut u8,
        len: u32,
    ) -> io::Result<usize> {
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
                WriteFile(
                    handle,
                    buffer,
                    len,
                    &mut transferred,
                    overlapped.as_mut_ptr() as *mut c_void,
                )
            } else {
                ReadFile(
                    handle,
                    buffer,
                    len,
                    &mut transferred,
                    overlapped.as_mut_ptr() as *mut c_void,
                )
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

/// One created server pipe instance. `create_secured` carries the custom
/// security descriptor from `IpcTransport.cs` (deny Network, authorized-user
/// ReadWrite, Administrators/SYSTEM FullControl); `create` uses the default
/// DACL (tests only).
pub struct PipeServer {
    io: PipeIo,
    // Kept alive for the pipe's lifetime; the kernel copies the SD at
    // creation, but holding it costs nothing and removes any doubt.
    #[allow(dead_code)]
    security_descriptor: Vec<u8>,
}

impl PipeServer {
    pub fn create(name: &str, first_instance: bool) -> Result<Self, String> {
        Self::create_with_security(name, first_instance, None)
    }

    pub fn create_secured(
        name: &str,
        first_instance: bool,
        authorized_user_sid: &str,
        include_current_user: bool,
        current_sid: Option<&str>,
    ) -> Result<Self, String> {
        let aces = crate::native::security::pipe_aces(
            include_current_user,
            current_sid,
            authorized_user_sid,
        );
        let sd = crate::native::security::build_security_descriptor(&aces)?;
        Self::create_with_security(name, first_instance, Some(sd))
    }

    pub fn create_with_security(
        name: &str,
        first_instance: bool,
        security_descriptor: Option<Vec<u8>>,
    ) -> Result<Self, String> {
        let wide = pipe_path(name);
        // FILE_FLAG_OVERLAPPED (like the C# PipeOptions.Asynchronous) so a
        // pending synchronous read on one half does not serialize/block a
        // write on the other half of the same pipe end.
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        // SECURITY_ATTRIBUTES (24 bytes x64): nLength, padding,
        // lpSecurityDescriptor, bInheritHandle.
        let mut attributes = vec![0u8; 24];
        let attributes_ptr = if let Some(sd) = &security_descriptor {
            attributes[0..4].copy_from_slice(&24u32.to_le_bytes());
            attributes[8..16].copy_from_slice(&(sd.as_ptr() as usize).to_le_bytes());
            attributes.as_ptr() as *const c_void
        } else {
            std::ptr::null()
        };
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                8,
                0,
                0,
                0,
                attributes_ptr,
            )
        };
        if handle as isize == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            return Err(format!("CreateNamedPipeW({name}) failed: error {err}"));
        }
        Ok(Self {
            io: PipeIo::from_raw(handle),
            security_descriptor: security_descriptor.unwrap_or_default(),
        })
    }

    /// Block until a client connects.
    pub fn connect(&self) -> Result<(), String> {
        let handle = self.io.handle as *mut c_void;
        // OVERLAPPED (32 bytes on x64) with its hEvent at offset 24.
        let mut overlapped = vec![0u8; 32];
        let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if !event.is_null() {
            overlapped[24..32].copy_from_slice(&(event as usize).to_le_bytes());
        }
        let ok = unsafe { ConnectNamedPipe(handle, overlapped.as_mut_ptr() as *mut c_void) };
        let result = if ok != 0 {
            Ok(())
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                Ok(())
            } else if err == ERROR_IO_PENDING {
                let waited = if event.is_null() {
                    0
                } else {
                    unsafe { WaitForSingleObject(event, u32::MAX) }
                };
                if waited != 0 {
                    Err(format!("WaitForSingleObject(connect) failed: {waited}"))
                } else {
                    let mut transferred: u32 = 0;
                    let got = unsafe {
                        GetOverlappedResult(
                            handle,
                            overlapped.as_mut_ptr() as *mut c_void,
                            &mut transferred,
                            0,
                        )
                    };
                    if got != 0 {
                        Ok(())
                    } else {
                        Err(format!(
                            "ConnectNamedPipe failed: error {}",
                            unsafe { GetLastError() }
                        ))
                    }
                }
            } else {
                Err(format!("ConnectNamedPipe failed: error {err}"))
            }
        };
        if !event.is_null() {
            unsafe {
                CloseHandle(event);
            }
        }
        result
    }

    pub fn into_channel(self) -> IpcChannel<PipeIo> {
        let reader = self.io.clone();
        IpcChannel::from_halves(reader, self.io)
    }

    pub fn handle(&self) -> usize {
        self.io.handle
    }
}

/// Connect to the engine pipe, waiting up to `timeout_ms` for it to appear.
pub fn connect_client(name: &str, timeout_ms: u32) -> Result<IpcChannel<PipeIo>, String> {
    let wide = pipe_path(name);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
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
            let io = PipeIo::from_raw(handle);
            let reader = io.clone();
            return Ok(IpcChannel::from_halves(reader, io));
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

#[cfg(test)]
mod tests {
    use super::*;
    use openwire_core::ipc::{HelloRequest, IpcMessage};
    use std::sync::mpsc;

    #[test]
    fn pipe_roundtrip() {
        let name = format!("OpenWire.Test.{}", std::process::id());
        let server = PipeServer::create(&name, true).expect("create pipe");
        let (tx, rx) = mpsc::channel::<String>();
        let client_name = name.clone();
        let client_thread = std::thread::spawn(move || {
            let channel = connect_client(&client_name, 5000).expect("client connect");
            let request = channel.receive().expect("receive ok").expect("some message");
            tx.send(request.type_name().to_string()).unwrap();
            channel
                .send(&IpcMessage::HelloRequest(HelloRequest {
                    correlation_id: Some("c9".into()),
                    client_version: "test".into(),
                }))
                .expect("client send");
        });
        server.connect().expect("server connect");
        let channel = server.into_channel();
        channel
            .send(&IpcMessage::HelloRequest(HelloRequest {
                correlation_id: Some("c1".into()),
                client_version: "1.0.1".into(),
            }))
            .expect("server send");
        assert_eq!(rx.recv().unwrap(), "hello");
        let response = channel.receive().expect("receive ok").expect("some message");
        assert_eq!(response.correlation_id(), Some("c9"));
        client_thread.join().unwrap();
    }
}
