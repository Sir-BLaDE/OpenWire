pub mod channel;
pub mod events;
pub mod peer_identity;
pub mod pipe_io;
pub mod requests;
pub mod responses;

pub use channel::{IpcChannel, MAX_MESSAGE_BYTES};
pub use pipe_io::{connect_pipe_client, PipeIo, PIPE_NAME};

pub use events::*;
pub use requests::*;
pub use responses::*;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

macro_rules! ipc_message {
    ($( $variant:ident => $ty:ty : $tag:literal ),+ $(,)?) => {
        #[derive(Debug, Clone, PartialEq)]
        pub enum IpcMessage {
            $( $variant($ty) ),+
        }

        impl IpcMessage {
            pub fn type_name(&self) -> &'static str {
                match self {
                    $( Self::$variant(_) => $tag ),+
                }
            }
            pub fn correlation_id(&self) -> Option<&str> {
                match self {
                    $( Self::$variant(m) => m.correlation_id.as_deref() ),+
                }
            }
            pub fn set_correlation_id(&mut self, id: Option<String>) {
                match self {
                    $( Self::$variant(m) => m.correlation_id = id.clone() ),+
                }
            }
        }

        impl Serialize for IpcMessage {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let value = match self {
                    $( Self::$variant(m) => serde_json::to_value(m)
                        .map_err(serde::ser::Error::custom)? ),+
                };
                let mut value = value;
                if let serde_json::Value::Object(ref mut map) = value {
                    map.insert("$type".to_string(), serde_json::Value::String(self.type_name().to_string()));
                }
                value.serialize(serializer)
            }
        }

        impl<'de> Deserialize<'de> for IpcMessage {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = serde_json::Value::deserialize(deserializer)?;
                let tag = value
                    .get("$type")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| serde::de::Error::custom("missing $type discriminator"))?
                    .to_string();
                match tag.as_str() {
                    $(
                        $tag => serde_json::from_value(value)
                            .map(Self::$variant)
                            .map_err(|e| serde::de::Error::custom(e.to_string())),
                    )+
                    other => Err(serde::de::Error::custom(format!("unknown $type: {other}"))),
                }
            }
        }
    };
}

ipc_message! {
    HelloRequest => HelloRequest: "hello",
    GetStatusRequest => GetStatusRequest: "getStatus",
    GetGraphRequest => GetGraphRequest: "getGraph",
    SubscribeLiveRequest => SubscribeLiveRequest: "subscribeLive",
    GetUsageRequest => GetUsageRequest: "getUsage",
    GetInsightsRequest => GetInsightsRequest: "getInsights",
    GetConnectionsRequest => GetConnectionsRequest: "getConnections",
    GetHardwareRequest => GetHardwareRequest: "getHardware",
    GetFirewallRequest => GetFirewallRequest: "getFirewall",
    SetFirewallModeRequest => SetFirewallModeRequest: "setFirewallMode",
    SetLockdownRequest => SetLockdownRequest: "setLockdown",
    SetAppBlockedRequest => SetAppBlockedRequest: "setAppBlocked",
    SaveFirewallProfileRequest => SaveFirewallProfileRequest: "saveFwProfile",
    DeleteFirewallProfileRequest => DeleteFirewallProfileRequest: "deleteFwProfile",
    ActivateFirewallProfileRequest => ActivateFirewallProfileRequest: "activateFwProfile",
    ResolveAppDecisionRequest => ResolveAppDecisionRequest: "resolveAppDecision",
    GetAlertsRequest => GetAlertsRequest: "getAlerts",
    AckAlertRequest => AckAlertRequest: "ackAlert",
    GetDevicesRequest => GetDevicesRequest: "getDevices",
    RenameDeviceRequest => RenameDeviceRequest: "renameDevice",
    ForgetDeviceRequest => ForgetDeviceRequest: "forgetDevice",
    GetSettingsRequest => GetSettingsRequest: "getSettings",
    SetSettingsRequest => SetSettingsRequest: "setSettings",
    GetBlocklistStatusRequest => GetBlocklistStatusRequest: "getBlocklistStatus",
    RefreshBlocklistsRequest => RefreshBlocklistsRequest: "refreshBlocklists",
    GetGeoIpStatusRequest => GetGeoIpStatusRequest: "getGeoIpStatus",
    UpdateGeoIpRequest => UpdateGeoIpRequest: "updateGeoIp",
    SetUiActiveRequest => SetUiActiveRequest: "setUiActive",
    GetStorageInfoRequest => GetStorageInfoRequest: "getStorageInfo",
    SetStorageLocationRequest => SetStorageLocationRequest: "setStorageLocation",
    ClearDataRequest => ClearDataRequest: "clearData",
    HelloResponse => HelloResponse: "helloResp",
    StatusResponse => StatusResponse: "statusResp",
    GraphResponse => GraphResponse: "graphResp",
    UsageResponse => UsageResponse: "usageResp",
    InsightsResponse => InsightsResponse: "insightsResp",
    ConnectionsResponse => ConnectionsResponse: "connectionsResp",
    HardwareResponse => HardwareResponse: "hardwareResp",
    FirewallResponse => FirewallResponse: "firewallResp",
    AlertsResponse => AlertsResponse: "alertsResp",
    DevicesResponse => DevicesResponse: "devicesResp",
    SettingsResponse => SettingsResponse: "settingsResp",
    BlocklistStatusResponse => BlocklistStatusResponse: "blocklistStatusResp",
    GeoIpStatusResponse => GeoIpStatusResponse: "geoIpStatusResp",
    StorageInfoResponse => StorageInfoResponse: "storageInfoResp",
    OkResponse => OkResponse: "okResp",
    ErrorResponse => ErrorResponse: "errorResp",
    LiveTickEvent => LiveTickEvent: "liveTick",
    AlertRaisedEvent => AlertRaisedEvent: "alertRaised",
    FirewallPromptEvent => FirewallPromptEvent: "firewallPrompt",
    DeviceChangedEvent => DeviceChangedEvent: "deviceChanged",
    StatusChangedEvent => StatusChangedEvent: "statusChanged"
}

pub fn serialize_message(message: &IpcMessage) -> Result<String, serde_json::Error> {
    serde_json::to_string(message)
}

pub fn deserialize_message(bytes: &[u8]) -> Result<IpcMessage, serde_json::Error> {
    serde_json::from_slice(bytes)
}
