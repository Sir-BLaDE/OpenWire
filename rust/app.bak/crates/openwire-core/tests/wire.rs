use openwire_core::ipc::{deserialize_message, serialize_message, IpcMessage};
use openwire_core::models::*;
use serde::de::DeserializeOwned;
use serde::Serialize;

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{}.json", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// C# writes whole doubles as `77`; serde writes `77.0`. JSON values are the
/// same number, so normalize integral floats to integers before comparing.
fn normalize(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(m) => serde_json::Value::Object(
            m.into_iter().map(|(k, v)| (k, normalize(v))).collect(),
        ),
        serde_json::Value::Array(a) => {
            serde_json::Value::Array(a.into_iter().map(normalize).collect())
        }
        serde_json::Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 9.007_199_254_740_992e15 => {
                serde_json::Value::Number(serde_json::Number::from(f as i64))
            }
            _ => serde_json::Value::Number(n),
        },
        other => other,
    }
}

fn roundtrip<T: Serialize + DeserializeOwned>(name: &str) {
    let raw = fixture(name);
    let expected: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let model: T = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("deserialize {name}: {e}"));
    let out = serde_json::to_value(&model).unwrap();
    assert_eq!(normalize(out), normalize(expected), "roundtrip {name}");
}

fn roundtrip_ipc(name: &str) {
    let raw = fixture(name);
    let expected: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let msg: IpcMessage = deserialize_message(raw.as_bytes())
        .unwrap_or_else(|e| panic!("deserialize {name}: {e}"));
    let out = serialize_message(&msg).unwrap();
    let out_v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(normalize(out_v), normalize(expected), "roundtrip {name}");
}

#[test]
fn model_fixtures() {
    roundtrip::<TrafficSample>("traffic-sample");
    roundtrip::<AppInfo>("app-info");
    roundtrip::<GeoInfo>("geo-info");
    roundtrip::<GeoInfo>("geo-unknown");
    roundtrip::<ConnectionInfo>("connection");
    roundtrip::<Alert>("alert");
    roundtrip::<Device>("device");
    roundtrip::<AppUsage>("app-usage");
    roundtrip::<HardwareSnapshot>("hardware-snapshot");
    roundtrip::<StorageInfo>("storage-info");
    roundtrip::<EngineStatus>("engine-status");
    roundtrip::<FirewallStatus>("firewall-status");
    roundtrip::<FirewallProfile>("firewall-profile");
    roundtrip::<AppSettings>("app-settings");
    roundtrip::<HostUsage>("host-usage");
    roundtrip::<CountryUsage>("country-usage");
    roundtrip::<TrafficTypeUsage>("traffic-type-usage");
    roundtrip::<AppQuota>("quota");
    roundtrip::<BlocklistSubscription>("blocklist-sub");
    roundtrip::<InsightsReport>("insights-report");
}

#[test]
fn ipc_fixtures() {
    roundtrip_ipc("hello-request");
    roundtrip_ipc("get-graph-request");
    roundtrip_ipc("get-graph-app-request");
    roundtrip_ipc("get-hardware-request");
    roundtrip_ipc("get-hardware-incr-request");
    roundtrip_ipc("set-app-blocked-request");
    roundtrip_ipc("get-alerts-request");
    roundtrip_ipc("hello-response");
    roundtrip_ipc("status-response");
    roundtrip_ipc("ok-response");
    roundtrip_ipc("error-response");
    roundtrip_ipc("live-tick-event");
    roundtrip_ipc("live-tick-apps-event");
    roundtrip_ipc("firewall-prompt-event");
    roundtrip_ipc("clear-data-request");
}

#[test]
fn ipc_rejects_unknown_type() {
    assert!(deserialize_message(br#"{"$type":"nope"}"#).is_err());
    assert!(deserialize_message(br#"{"foo":1}"#).is_err());
}

#[test]
fn hardware_defaults_omitted() {
    let raw = fixture("get-hardware-incr-request");
    let msg = deserialize_message(raw.as_bytes()).unwrap();
    match &msg {
        IpcMessage::GetHardwareRequest(r) => {
            assert_eq!(r.history_stream_id.as_deref(), Some("s1"));
            assert_eq!(r.after_history_sequence, 42);
            assert!(r.omit_details);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(msg.type_name(), "getHardware");
    assert_eq!(msg.correlation_id(), None);
}
