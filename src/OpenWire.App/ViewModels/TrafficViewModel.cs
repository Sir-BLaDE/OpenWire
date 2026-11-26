using System.ComponentModel;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenWire.App.Services;
using OpenWire.App.Util;
using OpenWire.Core.Models;
using OpenWire.Core.Util;

namespace OpenWire.App.ViewModels;

public enum TrafficSubView { Graph, Columns, Map }

/// <summary>The "Traffic Monitor" tab — folds the live graph, the usage columns and
/// a map into one screen with a sub-view toggle and a shared time range. Owns the
/// bottom dashboard (totals gauge, rates, WAN/LAN) so that selecting an application
/// in the filter panel can swap every number to that app's own data, GlassWire-style.</summary>
public partial class TrafficViewModel : ObservableObject
{
    private const double BarMax = 320; // px reference width for the WAN/LAN bars

    public GraphViewModel Graph { get; }
    public UsageViewModel Usage { get; }

    [ObservableProperty] private TrafficSubView _subView = TrafficSubView.Graph;
    [ObservableProperty] private GraphRange _range = GraphRange.FiveMinutes;

    // Graph bottom breakdown bar (down/up for the view + top app + top host).
    [ObservableProperty] private string _breakdownDown = "0 B";
    [ObservableProperty] private string _breakdownUp = "0 B";

    // The top app/host, split from the "+N more" affordance so the overflow can open a popup.
    [ObservableProperty] private string _topAppName = "";
    [ObservableProperty] private string _topHostName = "";
    [ObservableProperty] private string _moreAppsText = "";
    [ObservableProperty] private string _moreHostsText = "";
    [ObservableProperty] private bool _hasMoreApps;
    [ObservableProperty] private bool _hasMoreHosts;

    // True while a drag-selected band is shown: the bar then reports only the band's down/up
    // totals (the graph can't break a band down per app), so the app/host detail — whose "+N more"
    // popup binds the live whole-view lists — is hidden to avoid a band-vs-whole-view mismatch.
    [ObservableProperty] private bool _bandActive;

    // The time range shown at the graph's corner — the drag-selected band when selecting,
    // otherwise the currently-visible window.
    [ObservableProperty] private string _rangeLabel = "";
    private bool _selectionActive;
    private string _viewRangeText = "";

    // ---- bottom dashboard (machine-wide, or the selected app's own numbers) ----

    [ObservableProperty] private string _totalDown = "0 B";
    [ObservableProperty] private string _totalUp = "0 B";
    [ObservableProperty] private string _totalCombined = "0 B";
    [ObservableProperty] private string _downRate = "0 B/s";
    [ObservableProperty] private string _upRate = "0 B/s";
    [ObservableProperty] private double _downValue;
    [ObservableProperty] private double _upValue;
    [ObservableProperty] private string _wanText = "0 B";
    [ObservableProperty] private string _lanText = "0 B";
    [ObservableProperty] private double _wanBarWidth;
    [ObservableProperty] private double _lanBarWidth;

    // ---- app filter (set by clicking an application row in the filter panel) ----

    /// <summary>True while the graph and dashboard are narrowed to one application. The
    /// WAN/LAN bars hide (that split is only recorded machine-wide) in favour of an
    /// identity chip naming the filtered app.</summary>
    [ObservableProperty] private bool _appFilterActive;
    [ObservableProperty] private string _selectedAppName = "";
    [ObservableProperty] private string _selectedAppIconPath = "";

    private string? _appFilterId;
    // The filtered totals = the last loaded usage row for the app (base) + live deltas since.
    private long _appBaseIn, _appBaseOut;
    private double _appLiveIn, _appLiveOut;

    // Machine-wide numbers, kept while filtered so clearing the filter restores them instantly.
    private long _machineTotalIn, _machineTotalOut;
    private double _machineRateIn, _machineRateOut;

    /// <summary>Raised when the app filter is cleared from the dashboard chip, so the view
    /// can also clear the filter panel's row selection.</summary>
    public event Action? AppFilterClearRequested;

    public TrafficViewModel(EngineClient client)
    {
        Graph = new GraphViewModel(client);
        Usage = new UsageViewModel(client);
        // Re-base the filtered totals whenever a fresh usage load replaces the app rows.
        Usage.PropertyChanged += OnUsagePropertyChanged;
    }

    public async Task LoadAsync()
    {
        await Graph.LoadAsync();
        await Usage.LoadAsync();
        UpdateBreakdown();
    }

    /// <summary>Show the drag-selected band's totals in the breakdown bar.</summary>
    public void ApplySelection(double fromSec, double toSec, double downBytes, double upBytes)
    {
        _selectionActive = true;
        BandActive = true; // hide the whole-view app/host detail while the band's totals are shown
        BreakdownDown = ByteFormatter.Bytes((long)downBytes);
        BreakdownUp = ByteFormatter.Bytes((long)upBytes);
        RangeLabel = FormatRange(fromSec, toSec);
    }

    /// <summary>Back to whole-view totals once the band is dismissed.</summary>
    public void ClearSelection()
    {
        if (!_selectionActive) return;
        _selectionActive = false;
        BandActive = false;
        RangeLabel = _viewRangeText;
        UpdateBreakdown();
    }

    /// <summary>The graph's currently-visible time window, shown at the graph corner when no
    /// band is selected.</summary>
    public void SetViewRange(double fromSec, double toSec)
    {
        _viewRangeText = FormatRange(fromSec, toSec);
        if (!_selectionActive) RangeLabel = _viewRangeText;
    }

    private static string FormatRange(double fromSec, double toSec)
    {
        // Month name in the app's language (not the OS locale); the 24h clock is culture-neutral.
        var c = AppFormat.Culture;
        var f = DateTimeOffset.FromUnixTimeSeconds((long)fromSec).ToLocalTime();
        var t = DateTimeOffset.FromUnixTimeSeconds((long)toSec).ToLocalTime();
        return f.Date == t.Date
            ? $"{f.ToString("MMM d", c)}  {f:HH:mm} – {t:HH:mm}"
            : $"{f.ToString("MMM d HH:mm", c)} – {t.ToString("MMM d HH:mm", c)}";
    }

    private void UpdateBreakdown()
    {
        if (_selectionActive) return; // a reload must not stomp the band's totals

        if (_appFilterId is not null)
        {
            // Filtered: the bar reports the selected app alone. Host detail hides — the
            // recorded host rollup is machine-wide and can't be attributed to one app.
            BreakdownDown = ByteFormatter.Bytes(_appBaseIn);
            BreakdownUp = ByteFormatter.Bytes(_appBaseOut);
            TopAppName = SelectedAppName;
            HasMoreApps = false;
            MoreAppsText = "";
            TopHostName = "";
            HasMoreHosts = false;
            MoreHostsText = "";
            return;
        }

        var apps = Usage.Apps;
        var hosts = Usage.Hosts;
        BreakdownDown = ByteFormatter.Bytes(apps.Sum(a => a.BytesIn));
        BreakdownUp = ByteFormatter.Bytes(apps.Sum(a => a.BytesOut));

        TopAppName = apps.Count > 0 ? apps[0].App.Name : "";
        HasMoreApps = apps.Count > 1;
        MoreAppsText = HasMoreApps ? string.Format(Loc.S("L.Traffic.MoreFmt"), apps.Count - 1) : "";
        TopHostName = hosts.Count > 0 ? hosts[0].Host : "";
        HasMoreHosts = hosts.Count > 1;
        MoreHostsText = HasMoreHosts ? string.Format(Loc.S("L.Traffic.MoreFmt"), hosts.Count - 1) : "";
    }

    // ---- live data feeds (forwarded by MainViewModel on the UI thread) ----

    /// <summary>Headline status: machine-wide totals and the WAN/LAN split.</summary>
    public void OnStatus(EngineStatus s)
    {
        _machineTotalIn = s.TotalBytesIn;
        _machineTotalOut = s.TotalBytesOut;

        // WAN/LAN is only recorded machine-wide; the bars hide while an app filter is active.
        WanText = ByteFormatter.Bytes(s.TotalWanBytes);
        LanText = ByteFormatter.Bytes(s.TotalLanBytes);
        double barMax = Math.Max(1, Math.Max(s.TotalWanBytes, s.TotalLanBytes));
        WanBarWidth = s.TotalWanBytes / barMax * BarMax;
        LanBarWidth = s.TotalLanBytes / barMax * BarMax;

        if (_appFilterId is null) PublishDashboardTotals();
    }

    public void PushTick(DateTimeOffset time, double inBytes, double outBytes,
        List<AppTrafficDelta>? apps = null)
    {
        Graph.PushTick(time, inBytes, outBytes, apps);

        _machineRateIn = inBytes;
        _machineRateOut = outBytes;
        if (_appFilterId is { } id)
        {
            var mine = apps?.FirstOrDefault(a => string.Equals(a.AppId, id, StringComparison.OrdinalIgnoreCase));
            _appLiveIn += mine?.BytesIn ?? 0;
            _appLiveOut += mine?.BytesOut ?? 0;
            DownRate = ByteFormatter.Rate(mine?.BytesIn ?? 0);
            UpRate = ByteFormatter.Rate(mine?.BytesOut ?? 0);
            PublishDashboardTotals();
        }
        else
        {
            DownRate = ByteFormatter.Rate(inBytes);
            UpRate = ByteFormatter.Rate(outBytes);
        }
    }

    private void PublishDashboardTotals()
    {
        long down, up;
        if (_appFilterId is not null)
        {
            down = _appBaseIn + (long)_appLiveIn;
            up = _appBaseOut + (long)_appLiveOut;
        }
        else
        {
            down = _machineTotalIn;
            up = _machineTotalOut;
        }
        TotalDown = ByteFormatter.Bytes(down);
        TotalUp = ByteFormatter.Bytes(up);
        TotalCombined = ByteFormatter.Bytes(down + up);
        DownValue = down;
        UpValue = up;
    }

    // ---- app filter ----

    /// <summary>Narrow the graph and the whole bottom dashboard to one application
    /// (null clears the filter). No-op when the connected engine predates the feature,
    /// and when re-selecting the app already focused (a rebase there would throw away
    /// the live bytes accumulated since the last usage load).</summary>
    public void SetAppFilter(string? appId, string name = "", string iconPath = "")
    {
        if (appId is not null && !Graph.SupportsAppFilter) return;
        if (string.Equals(_appFilterId, appId, StringComparison.OrdinalIgnoreCase)) return;
        _appFilterId = appId;
        SelectedAppName = name;
        SelectedAppIconPath = iconPath;
        AppFilterActive = appId is not null;
        Graph.SetAppFilter(appId);
        RebaseAppTotals();
        // Rates re-publish on the next tick; totals swap immediately.
        if (appId is null)
        {
            DownRate = ByteFormatter.Rate(_machineRateIn);
            UpRate = ByteFormatter.Rate(_machineRateOut);
        }
        PublishDashboardTotals();
        UpdateBreakdown();
    }

    /// <summary>Drop an active app filter that the (re)connected engine cannot serve —
    /// otherwise the chip would keep promising an app-only view over machine-wide data
    /// (e.g. the service was rolled back to a pre-0.1.2 build across a reconnect).
    /// Decides from the version the just-answered Hello reported, NOT the client's live
    /// capability flag: that volatile resets on every disconnect, and a drop landing
    /// between the Hello reply and this continuation must not clear a filter the
    /// same-version engine still serves after its next restart.</summary>
    public void DropAppFilterIfUnsupported(string engineVersion)
    {
        if (!AppFilterActive) return;
        bool supported = Version.TryParse(engineVersion, out var v)
            && v.CompareTo(new Version(0, 1, 2)) >= 0;
        if (!supported) ClearAppFilter();
    }

    [RelayCommand]
    private void ClearAppFilter()
    {
        // The view also clears the filter panel's row selection; that path funnels back
        // into SetAppFilter(null).
        AppFilterClearRequested?.Invoke();
        SetAppFilter(null);
    }

    /// <summary>Reset the filtered totals to the freshest loaded usage row for the app.
    /// Looks in the untruncated row set — the visible Apps column keeps only the top 60,
    /// and a focused app ranking below that must not read as "0 B".</summary>
    private void RebaseAppTotals()
    {
        _appLiveIn = _appLiveOut = 0;
        _rebasedAgainst = Usage.AllApps;
        if (_appFilterId is not { } id) { _appBaseIn = _appBaseOut = 0; return; }
        var row = Usage.AllApps.FirstOrDefault(a => string.Equals(a.App.Id, id, StringComparison.OrdinalIgnoreCase));
        _appBaseIn = row?.BytesIn ?? 0;
        _appBaseOut = row?.BytesOut ?? 0;
    }

    // The AllApps snapshot the filtered totals were last rebased against. Apps is also
    // reassigned by column re-sorts of cached rows — only a genuinely fresh load (a new
    // AllApps reference) may rebase, or a mere header click would discard the live bytes
    // accumulated since the last load.
    private IReadOnlyList<AppUsage>? _rebasedAgainst;

    private void OnUsagePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(UsageViewModel.Apps) || _appFilterId is null) return;
        if (ReferenceEquals(Usage.AllApps, _rebasedAgainst)) return; // re-sort, not new data
        RebaseAppTotals();
        PublishDashboardTotals();
        UpdateBreakdown();
    }

    partial void OnRangeChanged(GraphRange value)
    {
        Graph.Range = value;   // triggers Graph reload
        Usage.Range = value;   // triggers Usage reload
        _ = RefreshBreakdownAsync();
    }

    /// <summary>Recompute the breakdown strip once the reloaded usage has arrived
    /// (otherwise the down/up/top-app/top-host totals go stale on a range change).</summary>
    private async Task RefreshBreakdownAsync()
    {
        try { await Usage.LoadAsync(); } catch { return; }
        UpdateBreakdown();
    }

    partial void OnSubViewChanged(TrafficSubView value)
    {
        if (value == TrafficSubView.Columns) _ = Usage.LoadAsync();
    }
}
