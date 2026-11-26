using System.ComponentModel;
using System.Globalization;
using System.Linq;
using System.Windows.Controls;
using System.Windows.Media;
using OpenWire.App.Controls;
using OpenWire.App.Util;
using OpenWire.App.ViewModels;
using OpenWire.Core.Models;
using OpenWire.Core.Util;

namespace OpenWire.App.Views;

public partial class TrafficView : UserControl
{
    // Segoe Fluent glyphs (built by code point to avoid embedding private-use chars).
    private static string Glyph(int code) => ((char)code).ToString();

    private TrafficViewModel? _vm;
    private GraphViewModel? _graph;

    public TrafficView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        // Control events (not VM events): safe to wire once for the view's lifetime.
        Graph.RangeSelected += OnGraphRangeSelected;
        Graph.SelectionCleared += OnGraphSelectionCleared;
        Graph.ViewChanged += (f, t) => _vm?.SetViewRange(f, t);
        Filter.CloseRequested += () => { Filter.Visibility = System.Windows.Visibility.Collapsed; SyncFilterColumn(); };
        // While the panel is open, hide whichever Usage column it's already listing.
        Filter.DimensionChanged += _ => SyncFilterColumn();
        // Clicking an application row narrows the graph + bottom dashboard to that app.
        Filter.AppSelected += row =>
        {
            if (_vm is null) return;
            _vm.SetAppFilter(row?.AppId, row?.Name ?? "", row?.IconPath ?? "");
            // The VM is the filter's source of truth. If it refused the set (the engine's
            // capability flag can flip mid-dispatch when the service dies), bounce the panel
            // back so a committed highlight never outlives a filter that doesn't exist.
            if (!string.Equals(_vm.Graph.AppFilterId, row?.AppId, System.StringComparison.OrdinalIgnoreCase))
                Filter.AdoptAppSelection(_vm.Graph.AppFilterId);
        };
        // Rows must not take a focus the engine can't serve (pre-0.1.2, or disconnected).
        Filter.CanFocusApps = () => _vm?.Graph.SupportsAppFilter == true;
    }

    private void OnToggleFilter(object sender, System.Windows.RoutedEventArgs e)
    {
        Filter.Visibility = Filter.Visibility == System.Windows.Visibility.Visible
            ? System.Windows.Visibility.Collapsed
            : System.Windows.Visibility.Visible;
        SyncFilterColumn();
    }

    /// <summary>Tells the Usage columns which dimension the open filter panel is listing (so that
    /// column hides), or -1 when the panel is closed (all columns show).</summary>
    private void SyncFilterColumn()
    {
        if (_vm is null) return;
        _vm.Usage.FilterDimension = Filter.Visibility == System.Windows.Visibility.Visible
            ? Filter.CurrentDimension : -1;
    }

    private void OnGraphRangeSelected(double fromSec, double toSec, double downBytes, double upBytes)
    {
        // The app/host detail (and its "+N more" popups) hides for the band, so dismiss any open
        // popup — it lists the whole view, not the band.
        AppsPopup.IsOpen = false;
        HostsPopup.IsOpen = false;
        _vm?.ApplySelection(fromSec, toSec, downBytes, upBytes);
    }

    private void OnGraphSelectionCleared() => _vm?.ClearSelection();

    private async void OnLoaded(object sender, System.Windows.RoutedEventArgs e)
    {
        if (DataContext is not TrafficViewModel vm) return;
        _vm = vm;
        _graph = vm.Graph;
        _graph.SeriesLoaded += OnSeriesLoaded;
        _graph.SampleReceived += OnSampleReceived;
        _graph.PinRequested += OnPinRequested;
        vm.AppFilterClearRequested += OnAppFilterClearRequested;
        vm.Usage.PropertyChanged += OnUsageChanged;
        // A reskin (theme/language) rebuilds this view while the VM keeps its state: the
        // fresh panel must re-highlight the row of a still-active app filter.
        Filter.AdoptAppSelection(vm.Graph.AppFilterId);
        Map.CountrySelected += OnCountrySelected;
        Strip.SelectionPreview += OnStripPreview;
        Strip.SelectionChanged += OnStripSelection;
        try { await vm.LoadAsync(); } catch { /* engine not ready */ }
        PushMap();
    }

    private void OnUnloaded(object sender, System.Windows.RoutedEventArgs e)
    {
        if (_graph is not null)
        {
            _graph.SeriesLoaded -= OnSeriesLoaded;
            _graph.SampleReceived -= OnSampleReceived;
            _graph.PinRequested -= OnPinRequested;
        }
        if (_vm is not null)
        {
            _vm.AppFilterClearRequested -= OnAppFilterClearRequested;
            _vm.Usage.PropertyChanged -= OnUsageChanged;
        }
        Map.CountrySelected -= OnCountrySelected;
        Strip.SelectionPreview -= OnStripPreview;
        Strip.SelectionChanged -= OnStripSelection;
    }

    private void OnSeriesLoaded(TrafficSeries series)
    {
        Graph.SetSeries(series);
        Strip.SetSeries(series);
    }

    private void OnSampleReceived(double epochSec, double inBytes, double outBytes)
    {
        Graph.AddSample(epochSec, inBytes, outBytes);
        Strip.AddSample(epochSec, inBytes, outBytes);
    }

    private void OnPinRequested(double epochSec, string label) => Graph.AddPin(epochSec, label);

    private void OnStripPreview(double fromSec, double toSec) => Graph.PreviewWindow(fromSec, toSec);

    private void OnStripSelection(double fromSec, double toSec, bool isFull, bool pinnedRight)
    {
        if (isFull) Graph.ResetZoom();
        else if (pinnedRight && Graph.IsLiveRange) Graph.SetLiveWindow(toSec - fromSec);
        else Graph.ZoomTo(fromSec, toSec);
    }

    private void OnUsageChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(UsageViewModel.Countries) || e.PropertyName == nameof(UsageViewModel.Hosts))
        {
            PushMap();
            if (DrillPanel.Visibility == System.Windows.Visibility.Visible && _drillIso is not null)
                OnCountrySelected(_drillIso); // refresh the open drill-down after a reload
        }
    }

    private void PushMap() => Map.SetData(_vm?.Usage.Countries.ToList() ?? new System.Collections.Generic.List<CountryUsage>());

    // ---- map projection toggle ----
    private void OnFlatMode(object sender, System.Windows.RoutedEventArgs e) { if (Map is not null) Map.Mode = WorldMap.MapMode.Flat; }
    private void OnGlobeMode(object sender, System.Windows.RoutedEventArgs e) { if (Map is not null) Map.Mode = WorldMap.MapMode.Globe; }
    private void OnResetView(object sender, System.Windows.RoutedEventArgs e) => Map.ResetView();

    // ---- per-country drill-down ----
    private string? _drillIso;

    private void OnCountrySelected(string iso)
    {
        if (string.IsNullOrEmpty(iso) || _vm is null) return;
        _drillIso = iso;

        var hosts = _vm.Usage.Hosts
            .Where(h => string.Equals(h.Geo.CountryCode, iso, System.StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(h => h.Total)
            .ToList();
        var country = _vm.Usage.Countries.FirstOrDefault(c => string.Equals(c.CountryCode, iso, System.StringComparison.OrdinalIgnoreCase));

        DrillCode.Text = OneChina.DisplayCode(iso);
        DrillName.Text = CountryName.Localized(iso, country?.CountryName ?? "");
        DrillFlag.Source = new CountryFlagConverter().Convert(iso, typeof(ImageSource), null, CultureInfo.InvariantCulture) as ImageSource;
        DrillHosts.ItemsSource = hosts;
        DrillEmpty.Visibility = hosts.Count == 0 ? System.Windows.Visibility.Visible : System.Windows.Visibility.Collapsed;

        long total = hosts.Count > 0 ? hosts.Sum(h => h.Total) : (country?.Total ?? 0);
        DrillFooter.Text = string.Format(Loc.S(hosts.Count == 1 ? "L.Traffic.DrillFooterOne" : "L.Traffic.DrillFooterMany"),
            hosts.Count, ByteFormatter.Bytes(total));
        DrillPanel.Visibility = System.Windows.Visibility.Visible;
    }

    private void OnDrillClose(object sender, System.Windows.RoutedEventArgs e)
    {
        DrillPanel.Visibility = System.Windows.Visibility.Collapsed;
        _drillIso = null;
    }

    // "+N more" overflow popups on the graph breakdown bar (StaysOpen=False → outside click closes).
    private void OnShowAllApps(object sender, System.Windows.RoutedEventArgs e) => AppsPopup.IsOpen = true;
    private void OnCloseApps(object sender, System.Windows.RoutedEventArgs e) => AppsPopup.IsOpen = false;
    private void OnShowAllHosts(object sender, System.Windows.RoutedEventArgs e) => HostsPopup.IsOpen = true;
    private void OnCloseHosts(object sender, System.Windows.RoutedEventArgs e) => HostsPopup.IsOpen = false;

    /// <summary>The dashboard chip cleared the app filter — drop the panel's row highlight too.</summary>
    private void OnAppFilterClearRequested() => Filter.ClearAppSelection();

    private void OnTogglePause(object sender, System.Windows.RoutedEventArgs e)
    {
        Graph.Paused = !Graph.Paused;
        PauseBtn.Content = Graph.Paused ? Glyph(0xE768) : Glyph(0xE769); // play / pause
        PauseBtn.ToolTip = Graph.Paused ? Loc.S("L.Traffic.ResumeLiveGraph") : Loc.S("L.Traffic.PauseLiveGraph");
    }
}
