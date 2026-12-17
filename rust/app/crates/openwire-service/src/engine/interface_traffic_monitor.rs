use crate::native::adapters;

pub const IF_TYPE_LOOPBACK: i64 = 24;
pub const IF_TYPE_TUNNEL: i64 = 131;
pub const IF_OPER_STATUS_UP: i64 = 1;

/// Driverless, unprivileged fallback reading cumulative per-interface byte
/// counters. Port of `InterfaceTrafficMonitor.cs`.
pub struct InterfaceTrafficMonitor;

impl InterfaceTrafficMonitor {
    pub fn new() -> Self {
        Self
    }

    pub fn read_global(&self) -> (i64, i64) {
        let adapters = adapters::get_adapters();
        let stats = adapters_stats();
        let mut in_bytes: i64 = 0;
        let mut out_bytes: i64 = 0;
        for adapter in &adapters {
            if adapter.oper_status != IF_OPER_STATUS_UP {
                continue;
            }
            if adapter.if_type == IF_TYPE_LOOPBACK || adapter.if_type == IF_TYPE_TUNNEL {
                continue;
            }
            if let Some((in_octets, out_octets)) = stats.get(&adapter.if_index) {
                in_bytes += *in_octets as i64;
                out_bytes += *out_octets as i64;
            }
        }
        (in_bytes, out_bytes)
    }
}

impl Default for InterfaceTrafficMonitor {
    fn default() -> Self {
        Self::new()
    }
}

fn adapters_stats() -> std::collections::HashMap<i64, (u64, u64)> {
    adapters::get_interface_stats()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_counters_nonnegative_and_plausible() {
        let monitor = InterfaceTrafficMonitor::new();
        let (in_bytes, out_bytes) = monitor.read_global();
        assert!(in_bytes >= 0 && out_bytes >= 0);
        // This machine has real traffic counters.
        assert!(in_bytes > 0 || out_bytes > 0, "in={in_bytes} out={out_bytes}");
    }
}
