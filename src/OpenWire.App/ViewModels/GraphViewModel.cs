using System.Collections.ObjectModel;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using OpenWire.App.Services;
using OpenWire.Core.Models;

namespace OpenWire.App.ViewModels;

/// <summary>Graph screen: owns the range selection, feeds the live traffic graph
/// control (via events consumed by the view), and lists the top apps. Can be
/// narrowed to a single application (GlassWire-style filter-panel selection):
/// the loaded series and the live per-second feed then cover only that app.</summary>
public partial class GraphViewModel : ObservableObject
{
    private readonly EngineClient _client;

    [ObservableProperty] private GraphRange _range = GraphRange.FiveMinutes;
    [ObservableProperty] private ObservableCollection<AppUsage> _topApps = new();

    /// <summary>The application the graph is narrowed to, or null for the whole machine.</summary>
    public string? AppFilterId { get; private set; }

    /// <summary>True when the connected engine can serve app-filtered series (protocol 0.1.2+).</summary>
    public bool SupportsAppFilter => _client.SupportsAppGraphFilter;

    /// <summary>Raised when a full historical series has been (re)loaded.</summary>
    public event Action<TrafficSeries>? SeriesLoaded;

    /// <summary>Raised for each live per-second sample (epochSec, inBytes, outBytes).</summary>
    public event Action<double, double, double>? SampleReceived;

    /// <summary>Raised to drop a marker on the graph (epochSec, label) — e.g. a new app.</summary>
    public event Action<double, string>? PinRequested;

    public void NotifyNewApp(string name) =>
        PinRequested?.Invoke(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0, name);

    public GraphViewModel(EngineClient client) => _client = client;

    /// <summary>Narrow the graph to one application (null = back to the whole machine)
    /// and reload the series filtered accordingly.</summary>
    public void SetAppFilter(string? appId)
    {
        if (string.Equals(AppFilterId, appId, StringComparison.OrdinalIgnoreCase)) return;
        AppFilterId = appId;
        _ = ReloadAsync();
    }

    public async Task LoadAsync()
    {
        var graph = await _client.GetGraphAsync(Range, AppFilterId);
        SeriesLoaded?.Invoke(graph.Series);

        var usageRange = Range == GraphRange.FiveMinutes ? GraphRange.Day : Range;
        var usage = await _client.GetUsageAsync(usageRange, UsageGroupBy.Apps);
        TopApps = new ObservableCollection<AppUsage>(usage.Apps.Take(14));
    }

    public void PushTick(DateTimeOffset time, double inBytes, double outBytes,
        List<AppTrafficDelta>? apps = null)
    {
        if (Range != GraphRange.FiveMinutes) return;
        if (AppFilterId is { } id)
        {
            // App-filtered live feed: this app's share of the second (0 when it didn't move).
            var mine = apps?.FirstOrDefault(a => string.Equals(a.AppId, id, StringComparison.OrdinalIgnoreCase));
            SampleReceived?.Invoke(time.ToUnixTimeMilliseconds() / 1000.0, mine?.BytesIn ?? 0, mine?.BytesOut ?? 0);
            return;
        }
        SampleReceived?.Invoke(time.ToUnixTimeMilliseconds() / 1000.0, inBytes, outBytes);
    }

    partial void OnRangeChanged(GraphRange value) => _ = ReloadAsync();

    private async Task ReloadAsync()
    {
        try { await LoadAsync(); } catch { /* engine hiccup: keep the current series */ }
    }
}
