use serde::{Deserialize, Serialize};

macro_rules! string_enum {
    ($name:ident, $default:ident, { $($variant:ident),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $name { $($variant),+ }
        impl Default for $name {
            fn default() -> Self { Self::$default }
        }
    };
}

string_enum!(TrafficDirection, Incoming, { Incoming, Outgoing });
string_enum!(TransportProtocol, Tcp, { Tcp, Udp, Other });
string_enum!(FirewallMode, Off, { Off, ClickToBlock, AskToConnect });
string_enum!(AppFirewallStatus, Allowed, { Allowed, Blocked, Pending });
string_enum!(UsageGroupBy, Apps, { Apps, Hosts, TrafficType, Country });
string_enum!(QuotaPeriod, Monthly, { Daily, Weekly, Monthly });
string_enum!(AlertSeverity, Info, { Info, Warning, Critical });
string_enum!(AnomalyKind, VolumeSpike, { VolumeSpike, UploadHeavy, NewCountry, OddHour });
string_enum!(ReputationState, Unknown, { Unknown, Scanning, Clean, Flagged, NotFound, Error });
string_enum!(ClearDataMode, MinuteHistory, { MinuteHistory, AllHistory });
string_enum!(DeviceKind, Unknown, {
    Unknown, ThisComputer, Router, Computer, Phone, Tablet, Television,
    GameConsole, Printer, Camera, SmartHome, Server
});
string_enum!(AlertKind, NewApp, {
    NewApp, AppInfoChanged, NewDevice, DeviceLeft, DnsServerChanged, ArpSpoofing,
    RdpConnection, DataLimitReached, AppBlocked, HostsFileChanged, BlockedAppAttempt,
    Info, UsageAnomaly, ProxySettingsChanged, InternetAccessChanged, SuspiciousHost,
    DataQuotaReached, Lockdown
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GraphRange {
    FiveMinutes,
    ThreeHours,
    Day,
    Week,
    Month,
    Unlimited,
}

impl Default for GraphRange {
    fn default() -> Self {
        Self::FiveMinutes
    }
}

impl GraphRange {
    /// `GraphRangeExtensions.Duration` in seconds (Unlimited caps at ~5 years).
    pub fn duration_secs(&self) -> i64 {
        match self {
            Self::FiveMinutes => 5 * 60,
            Self::ThreeHours => 3 * 60 * 60,
            Self::Day => 24 * 60 * 60,
            Self::Week => 7 * 24 * 60 * 60,
            Self::Month => 30 * 24 * 60 * 60,
            Self::Unlimited => 365 * 5 * 24 * 60 * 60,
        }
    }

    /// `GraphRangeExtensions.IntervalSeconds`.
    pub fn interval_seconds(&self) -> i64 {
        match self {
            Self::FiveMinutes => 1,
            Self::ThreeHours => 60,
            Self::Day => 60 * 5,
            Self::Week => 60 * 60,
            Self::Month => 60 * 60 * 4,
            Self::Unlimited => 60 * 60 * 24,
        }
    }

    /// `GraphRangeExtensions.Label`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::FiveMinutes => "5 minutes",
            Self::ThreeHours => "3 hours",
            Self::Day => "Day",
            Self::Week => "Week",
            Self::Month => "Month",
            Self::Unlimited => "Unlimited",
        }
    }
}
