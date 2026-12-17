use std::sync::Arc;

use openwire_core::models::{ConnectionInfo, TransportProtocol};

use crate::native::iphlpapi;

use super::process_resolver::ProcessResolver;

/// Snapshots the live TCP/UDP connection table (IPv4 + IPv6) and attributes
/// each endpoint to its owning application. Port of `ConnectionEnumerator.cs`.
pub struct ConnectionEnumerator {
    processes: Arc<ProcessResolver>,
}

impl ConnectionEnumerator {
    pub fn new(processes: Arc<ProcessResolver>) -> Self {
        Self { processes }
    }

    pub fn snapshot(&self) -> Vec<ConnectionInfo> {
        let endpoints = iphlpapi::get_all_endpoints();
        let mut list = Vec::with_capacity(endpoints.len());
        for ep in endpoints {
            let app = self.processes.resolve(ep.process_id);
            list.push(ConnectionInfo {
                protocol: if ep.is_tcp {
                    TransportProtocol::Tcp
                } else {
                    TransportProtocol::Udp
                },
                local_address: ep.local_address.to_string(),
                local_port: ep.local_port,
                remote_address: ep.remote_address.to_string(),
                remote_port: ep.remote_port,
                state: if ep.is_tcp {
                    iphlpapi::tcp_state_name(ep.state).to_string()
                } else {
                    "-".to_string()
                },
                process_id: ep.process_id,
                app_id: app.id,
                app_name: app.name,
                ..Default::default()
            });
        }
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_own_endpoints_if_any() {
        let enumerator = ConnectionEnumerator::new(Arc::new(ProcessResolver::new()));
        let snapshot = enumerator.snapshot();
        assert!(!snapshot.is_empty());
        for conn in &snapshot {
            assert!(conn.process_id >= 0);
            assert_eq!(conn.remote_display(), conn.remote_display()); // never panics
        }
    }
}
