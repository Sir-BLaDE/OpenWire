use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const TASK_NAME: &str = r"OpenWire\Autostart";
const TIMEOUT: Duration = Duration::from_secs(15);

fn schtasks_path() -> String {
    let windows = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
    format!(r"{windows}\System32\schtasks.exe")
}

fn run_schtasks(arguments: &[&str]) -> i32 {
    let spawned = Command::new(schtasks_path())
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(_) => return -1,
    };
    let deadline = Instant::now() + TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return status.code().unwrap_or(-1);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return -1;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return -1,
        }
    }
}

/// Returns true only when the legacy task existed and was successfully removed.
/// Port of `LegacyAutoStartTask.RemoveIfPresent`.
pub fn remove_if_present() -> bool {
    if run_schtasks(&["/Query", "/TN", TASK_NAME]) != 0 {
        return false;
    }
    run_schtasks(&["/Delete", "/TN", TASK_NAME, "/F"]) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_does_not_delete_anything() {
        // Safe probe only: never calls remove_if_present (destructive by design).
        let code = run_schtasks(&["/Query", "/TN", TASK_NAME]);
        // 0 when present, 1 when absent; either is a successful schtasks run.
        assert!(code == 0 || code == 1, "schtasks query exit code {code}");
    }
}
