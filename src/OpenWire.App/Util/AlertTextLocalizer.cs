using System.Globalization;
using System.Text.RegularExpressions;
using OpenWire.Core.Models;

namespace OpenWire.App.Util;

/// <summary>
/// Translates engine-generated alert titles/messages for display. The engine persists
/// alerts in English; this maps known patterns to localized strings at render time so
/// existing stored alerts are also translated.
/// </summary>
public static class AlertTextLocalizer
{
    public static Alert Localize(Alert a)
    {
        // Clone only the fields the UI reads; keep ids/associations intact.
        return new Alert
        {
            Id = a.Id,
            Time = a.Time,
            Kind = a.Kind,
            Severity = a.Severity,
            Title = LocalizeTitle(a),
            Message = LocalizeMessage(a),
            AppId = a.AppId,
            AppName = a.AppName,
            AppIconPngBase64 = a.AppIconPngBase64,
            DeviceId = a.DeviceId,
            RemoteHost = a.RemoteHost,
            Acknowledged = a.Acknowledged,
        };
    }

    private static string LocalizeTitle(Alert a)
    {
        var t = a.Title ?? "";
        return t switch
        {
            "New app connected to the network" => Loc.S("L.Alert.NewApp.Title"),
            "Application changed" => Loc.S("L.Alert.AppChanged.Title"),
            "New device on your network" => Loc.S("L.Alert.NewDevice.Title"),
            "Device left your network" => Loc.S("L.Alert.DeviceLeft.Title"),
            "DNS server changed" => Loc.S("L.Alert.DnsChanged.Title"),
            "Remote Desktop connection" => Loc.S("L.Alert.Rdp.Title"),
            "Data plan limit approaching" => Loc.S("L.Alert.DataLimit.Title"),
            "Hosts file changed" => Loc.S("L.Alert.HostsChanged.Title"),
            "Gateway MAC address changed" => Loc.S("L.Alert.ArpSpoof.Title"),
            "Proxy settings changed" => Loc.S("L.Alert.ProxyChanged.Title"),
            "Internet access restored" => Loc.S("L.Alert.InternetRestored.Title"),
            "Internet access lost" => Loc.S("L.Alert.InternetLost.Title"),
            "Suspicious host contacted" => Loc.S("L.Alert.SuspiciousHost.Title"),
            "Data quota reached" => Loc.S("L.Alert.QuotaReached.Title"),
            "Data quota almost reached" => Loc.S("L.Alert.QuotaAlmost.Title"),
            "Network locked down" => Loc.S("L.Alert.LockdownOn.Title"),
            "Lock-down lifted" => Loc.S("L.Alert.LockdownOff.Title"),
            "Lock-down expired" => Loc.S("L.Alert.LockdownExpired.Title"),
            _ => LocalizeDynamicTitle(a, t),
        };
    }

    private static string LocalizeDynamicTitle(Alert a, string t)
    {
        // "{app} traffic spike"
        var m = Regex.Match(t, @"^(?<app>.+) traffic spike$");
        if (m.Success) return string.Format(Loc.S("L.Alert.TrafficSpike.TitleFmt"), m.Groups["app"].Value);

        // "{app} is upload-heavy"
        m = Regex.Match(t, @"^(?<app>.+) is upload-heavy$");
        if (m.Success) return string.Format(Loc.S("L.Alert.UploadHeavy.TitleFmt"), m.Groups["app"].Value);

        // "First contact with {country}"
        m = Regex.Match(t, @"^First contact with (?<c>.+)$");
        if (m.Success) return string.Format(Loc.S("L.Alert.FirstContact.TitleFmt"), m.Groups["c"].Value);

        // "Activity at an unusual hour (HH:00)"
        m = Regex.Match(t, @"^Activity at an unusual hour \((?<h>\d{2}):00\)$");
        if (m.Success) return string.Format(Loc.S("L.Alert.UnusualHour.TitleFmt"), m.Groups["h"].Value);

        // Data plan projected to exceed / almost reached variants from AlertEngine have fixed titles above.
        // Fallback: return original.
        return t;
    }

    private static string LocalizeMessage(Alert a)
    {
        var msg = a.Message ?? "";
        switch (a.Kind)
        {
            case AlertKind.NewApp:
                // "{name} ({path}) connected for the first time."
                {
                    var m = Regex.Match(msg, @"^(?<name>.+) \((?<path>.+)\) connected for the first time\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.NewApp.MsgFmt"), m.Groups["name"].Value, m.Groups["path"].Value);
                }
                // "A new application (pid {pid}) connected for the first time."
                {
                    var m = Regex.Match(msg, @"^A new application \(pid (?<pid>\d+)\) connected for the first time\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.NewApp.MsgPidFmt"), m.Groups["pid"].Value);
                }
                break;

            case AlertKind.AppInfoChanged:
                {
                    var m = Regex.Match(msg, @"^(?<name>.+) changed: (?<changes>.+)\. Was: (?<old>.+)$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.AppChanged.MsgFmt"), m.Groups["name"].Value, m.Groups["changes"].Value, m.Groups["old"].Value);
                }
                break;

            case AlertKind.NewDevice:
                // "{name} ({ip}) — {vendor}"
                {
                    var m = Regex.Match(msg, @"^(?<name>.+) \((?<ip>.+)\) — (?<vendor>.+)$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.NewDevice.MsgFmt"), m.Groups["name"].Value, m.Groups["ip"].Value, m.Groups["vendor"].Value);
                }
                break;

            case AlertKind.DeviceLeft:
                {
                    var m = Regex.Match(msg, @"^(?<name>.+) \((?<ip>.+)\) is no longer responding\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.DeviceLeft.MsgFmt"), m.Groups["name"].Value, m.Groups["ip"].Value);
                }
                break;

            case AlertKind.DnsServerChanged:
                {
                    var m = Regex.Match(msg, @"^System DNS changed from \[(?<old>.*)\] to \[(?<now>.*)\]\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.DnsChanged.MsgFmt"), m.Groups["old"].Value, m.Groups["now"].Value);
                }
                break;

            case AlertKind.RdpConnection:
                if (msg == "An inbound Remote Desktop (RDP) session was detected.")
                    return Loc.S("L.Alert.Rdp.Msg");
                break;

            case AlertKind.DataLimitReached:
                {
                    var m = Regex.Match(msg, @"^You've used (?<pct>.+)% of your (?<limit>.+) data plan this period\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.DataLimit.MsgFmt"), m.Groups["pct"].Value, m.Groups["limit"].Value);
                }
                break;

            case AlertKind.HostsFileChanged:
                {
                    var m = Regex.Match(msg, @"^The system hosts file was modified \((?<time>.+)\)\. This can redirect websites silently\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.HostsChanged.MsgFmt"), m.Groups["time"].Value);
                }
                break;

            case AlertKind.ArpSpoofing:
                {
                    var m = Regex.Match(msg, @"^The default gateway (?<ip>.+) changed MAC from (?<old>.+) to (?<new>.+)\. This can indicate ARP spoofing\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.ArpSpoof.MsgFmt"), m.Groups["ip"].Value, m.Groups["old"].Value, m.Groups["new"].Value);
                }
                break;

            case AlertKind.ProxySettingsChanged:
                if (msg.Contains("system proxy changed"))
                {
                    var m = Regex.Match(msg, @"^The system proxy changed from '(?<old>.*)' to '(?<new>.*)' \(enabled=(?<en>.+)\)\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.ProxyChanged.MsgFmt"), m.Groups["old"].Value, m.Groups["new"].Value, m.Groups["en"].Value);
                }
                break;

            case AlertKind.InternetAccessChanged:
                if (msg == "OpenWire can reach the internet again.") return Loc.S("L.Alert.InternetRestored.Msg");
                if (msg == "OpenWire can no longer reach the internet.") return Loc.S("L.Alert.InternetLost.Msg");
                break;

            case AlertKind.SuspiciousHost:
                {
                    var m = Regex.Match(msg, @"^(?<app>.+) connected to (?<remote>.+) \((?<reasons>.+)\)\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.SuspiciousHost.MsgFmt"), m.Groups["app"].Value, m.Groups["remote"].Value, m.Groups["reasons"].Value);
                }
                break;

            case AlertKind.DataQuotaReached:
                {
                    var m = Regex.Match(msg, @"^You've used (?<used>.+) of your (?<limit>.+) data plan \(day (?<day>\d+)/(?<total>\d+) of the billing cycle\)\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.QuotaReached.MsgFmt"), m.Groups["used"].Value, m.Groups["limit"].Value, m.Groups["day"].Value, m.Groups["total"].Value);
                    m = Regex.Match(msg, @"^You've used (?<used>.+) of your (?<limit>.+) data plan \((?<pct>.+)%\)\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.QuotaAlmost.MsgFmt"), m.Groups["used"].Value, m.Groups["limit"].Value, m.Groups["pct"].Value);
                }
                break;

            case AlertKind.Lockdown:
                if (msg == "All new network connections are being blocked until you turn lock-down off.")
                    return Loc.S("L.Alert.LockdownOn.Msg");
                if (msg == "New network connections are allowed again.")
                    return Loc.S("L.Alert.LockdownOff.Msg");
                if (msg.StartsWith("Lock-down was automatically turned off after "))
                {
                    var m = Regex.Match(msg, @"^Lock-down was automatically turned off after (?<dur>.+)\.$");
                    if (m.Success) return string.Format(Loc.S("L.Alert.LockdownExpired.MsgFmt"), m.Groups["dur"].Value);
                }
                break;

            case AlertKind.UsageAnomaly:
                return LocalizeAnomalyMessage(msg);
        }

        return msg;
    }

    private static string LocalizeAnomalyMessage(string msg)
    {
        // "{app} used {x} in the last hour, {mult}x its hourly average ({avg})."
        var m = Regex.Match(msg, @"^(?<app>.+) used (?<x>.+) in the last hour, (?<mult>.+)x its hourly average \((?<avg>.+)\)\.$");
        if (m.Success) return string.Format(Loc.S("L.Alert.Anomaly.Spike.MsgFmt"), m.Groups["app"].Value, m.Groups["x"].Value, m.Groups["mult"].Value, m.Groups["avg"].Value);

        // "{app} uploaded {up} vs {down} downloaded in the last hour."
        m = Regex.Match(msg, @"^(?<app>.+) uploaded (?<up>.+) vs (?<down>.+) downloaded in the last hour\.$");
        if (m.Success) return string.Format(Loc.S("L.Alert.Anomaly.Upload.MsgFmt"), m.Groups["app"].Value, m.Groups["up"].Value, m.Groups["down"].Value);

        // "{app} connected to {country} for the first time in its recorded history."
        m = Regex.Match(msg, @"^(?<app>.+) connected to (?<country>.+) for the first time in its recorded history\.$");
        if (m.Success) return string.Format(Loc.S("L.Alert.Anomaly.FirstContact.MsgFmt"), m.Groups["app"].Value, m.Groups["country"].Value);

        // "Network traffic was {x} higher than usual for this hour of day."
        m = Regex.Match(msg, @"^Network traffic was (?<x>.+) higher than usual for this hour of day\.$");
        if (m.Success) return string.Format(Loc.S("L.Alert.Anomaly.UnusualHour.MsgFmt"), m.Groups["x"].Value);

        return msg;
    }
}
