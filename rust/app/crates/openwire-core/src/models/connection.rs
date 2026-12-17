use serde::{Deserialize, Serialize, Serializer};
use serde::ser::SerializeMap;

use super::enums::TransportProtocol;
use super::geo::GeoInfo;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnectionInfo {
    pub protocol: TransportProtocol,
    pub local_address: String,
    pub local_port: i64,
    pub remote_address: String,
    pub remote_port: i64,
    pub remote_host: String,
    pub state: String,
    pub process_id: i64,
    pub app_id: String,
    pub app_name: String,
    pub geo: GeoInfo,
}

impl Default for ConnectionInfo {
    fn default() -> Self {
        Self {
            protocol: TransportProtocol::default(),
            local_address: String::new(),
            local_port: 0,
            remote_address: String::new(),
            remote_port: 0,
            remote_host: String::new(),
            state: String::new(),
            process_id: 0,
            app_id: String::new(),
            app_name: String::new(),
            geo: GeoInfo::unknown(),
        }
    }
}

impl ConnectionInfo {
    pub fn remote_display(&self) -> &str {
        if self.remote_host.is_empty() {
            &self.remote_address
        } else {
            &self.remote_host
        }
    }
}

impl Serialize for ConnectionInfo {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(Some(12))?;
        m.serialize_entry("protocol", &self.protocol)?;
        m.serialize_entry("localAddress", &self.local_address)?;
        m.serialize_entry("localPort", &self.local_port)?;
        m.serialize_entry("remoteAddress", &self.remote_address)?;
        m.serialize_entry("remotePort", &self.remote_port)?;
        m.serialize_entry("remoteHost", &self.remote_host)?;
        m.serialize_entry("state", &self.state)?;
        m.serialize_entry("processId", &self.process_id)?;
        m.serialize_entry("appId", &self.app_id)?;
        m.serialize_entry("appName", &self.app_name)?;
        m.serialize_entry("geo", &self.geo)?;
        m.serialize_entry("remoteDisplay", &self.remote_display())?;
        m.end()
    }
}
