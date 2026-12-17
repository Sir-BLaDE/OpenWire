use std::ffi::c_void;

#[link(name = "kernel32")]
extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> *mut c_void;
    fn Process32FirstW(handle: *mut c_void, entry: *mut u8) -> i32;
    fn Process32NextW(handle: *mut c_void, entry: *mut u8) -> i32;
    fn OpenProcess(access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetProcessTimes(
        handle: *mut c_void,
        creation: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn GetProcessIoCounters(handle: *mut c_void, counters: *mut u8) -> i32;
}

#[link(name = "psapi")]
extern "system" {
    fn GetProcessMemoryInfo(
        handle: *mut c_void,
        counters: *mut u8,
        counters_size: u32,
    ) -> i32;
}

const TH32CS_SNAPPROCESS: u32 = 0x2;
const PROCESS_QUERY_INFORMATION: u32 = 0x400;
const PROCESS_VM_READ: u32 = 0x10;
// PROCESSENTRY32W (x64): dwSize@0, cntUsage@4, th32ProcessID@8,
// th32DefaultHeapID@16, th32ModuleID@24, cntThreads@28, th32ParentProcessID@32,
// pcPriClassBase@36, dwFlags@40, szExeFile WCHAR[260]@44. Size 568.
const ENTRY_SIZE: usize = 568;
const ENTRY_PID: usize = 8;
const ENTRY_EXE: usize = 44;
const ENTRY_EXE_CHARS: usize = 260;
// PROCESS_MEMORY_COUNTERS (x64): WorkingSetSize@16. Size 72.
const MEM_WORKING_SET: usize = 16;
const MEM_SIZE: usize = 72;
// IO_COUNTERS: ReadTransferCount@24, WriteTransferCount@32. Size 48.
const IO_READ_TRANSFER: usize = 24;
const IO_WRITE_TRANSFER: usize = 32;
const IO_SIZE: usize = 48;

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessEntry {
    pub pid: i64,
    pub exe_file_name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProcessTimes {
    /// Creation FILETIME (100ns since 1601) — identity stamp for PID reuse.
    pub start_stamp: u64,
    /// Kernel+user time in 100ns ticks (TimeSpan.Ticks units).
    pub cpu_ticks: u64,
    pub working_set_bytes: i64,
    /// Read+Write transfer bytes; 0 when the IO read failed (like the C#).
    pub io_bytes: u64,
}

/// Enumerate processes via Toolhelp32 (pid + exe file name).
pub fn enumerate_processes() -> Vec<ProcessEntry> {
    let mut out = Vec::new();
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if handle.is_null() || handle as isize == -1 {
        return out;
    }
    let mut entry = vec![0u8; ENTRY_SIZE];
    entry[0..4].copy_from_slice(&(ENTRY_SIZE as u32).to_le_bytes());
    let mut ok = unsafe { Process32FirstW(handle, entry.as_mut_ptr()) };
    while ok != 0 {
        let pid = u32::from_le_bytes(entry[ENTRY_PID..ENTRY_PID + 4].try_into().unwrap());
        let units: Vec<u16> = entry[ENTRY_EXE..ENTRY_EXE + ENTRY_EXE_CHARS * 2]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        out.push(ProcessEntry {
            pid: pid as i64,
            exe_file_name: String::from_utf16_lossy(&units),
        });
        entry[0..4].copy_from_slice(&(ENTRY_SIZE as u32).to_le_bytes());
        ok = unsafe { Process32NextW(handle, entry.as_mut_ptr()) };
    }
    unsafe {
        CloseHandle(handle);
    }
    out
}

/// Read times/memory/IO for one process. None when the process can't be
/// opened or times/memory fail (mirrors the C# per-process try/catch skip);
/// IO failures yield io_bytes = 0.
pub fn read_process_times(pid: i64) -> Option<ProcessTimes> {
    if pid <= 0 {
        return None;
    }
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            0,
            pid as u32,
        )
    };
    if handle.is_null() || handle as isize == -1 {
        // Fall back to limited-information open for times (memory may fail).
        let limited = unsafe { OpenProcess(0x1000, 0, pid as u32) };
        if limited.is_null() || limited as isize == -1 {
            return None;
        }
        let result = read_times_from(limited, true);
        unsafe {
            CloseHandle(limited);
        }
        return result;
    }
    let result = read_times_from(handle, false);
    unsafe {
        CloseHandle(handle);
    }
    result
}

fn read_times_from(handle: *mut c_void, _limited: bool) -> Option<ProcessTimes> {
    let (mut creation, mut exit, mut kernel, mut user) = (0u64, 0u64, 0u64, 0u64);
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    if ok == 0 {
        return None;
    }
    let mut mem = vec![0u8; MEM_SIZE];
    mem[0..4].copy_from_slice(&(MEM_SIZE as u32).to_le_bytes());
    let mem_ok = unsafe { GetProcessMemoryInfo(handle, mem.as_mut_ptr(), MEM_SIZE as u32) };
    if mem_ok == 0 {
        return None;
    }
    let working_set = usize::from_le_bytes(mem[MEM_WORKING_SET..MEM_WORKING_SET + 8].try_into().unwrap()) as i64;
    let mut io = vec![0u8; IO_SIZE];
    let io_ok = unsafe { GetProcessIoCounters(handle, io.as_mut_ptr()) };
    let io_bytes = if io_ok != 0 {
        let read = u64::from_le_bytes(io[IO_READ_TRANSFER..IO_READ_TRANSFER + 8].try_into().unwrap());
        let write = u64::from_le_bytes(io[IO_WRITE_TRANSFER..IO_WRITE_TRANSFER + 8].try_into().unwrap());
        read + write
    } else {
        0
    };
    Some(ProcessTimes {
        start_stamp: creation,
        cpu_ticks: kernel + user,
        working_set_bytes: working_set,
        io_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerate_and_read_self() {
        let processes = enumerate_processes();
        assert!(!processes.is_empty());
        let me = processes
            .iter()
            .find(|p| p.pid == std::process::id() as i64)
            .expect("own process enumerated");
        assert!(me.exe_file_name.to_lowercase().ends_with(".exe"), "{me:?}");
        let times = read_process_times(std::process::id() as i64).expect("own times");
        assert!(times.working_set_bytes > 0, "{times:?}");
        assert!(times.start_stamp > 0);
    }
}
