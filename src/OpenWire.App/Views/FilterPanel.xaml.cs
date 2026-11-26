using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using OpenWire.App.Util;
using OpenWire.App.ViewModels;
using OpenWire.Core.Models;

namespace OpenWire.App.Views;

/// <summary>
/// GlassWire-style filter side panel for the Traffic screen: one ranked
/// [icon] name [in] [out] list, switchable between Applications / Hosts /
/// Traffic types / Countries, with WAN-LAN, direction and name-search filters.
/// Self-contained: point its DataContext at the shared <see cref="UsageViewModel"/>
/// and it re-applies the filters whenever the usage collections reload.
/// </summary>
public partial class FilterPanel : UserControl
{
    /// <summary>Raised when the user clicks the panel's close (X) button.</summary>
    public event Action? CloseRequested;

    /// <summary>Raised when the listed dimension changes (0 apps · 1 hosts · 2 types · 3 countries),
    /// so the host can hide the matching Usage column while the panel is open.</summary>
    public event Action<int>? DimensionChanged;

    /// <summary>Raised when an application row is selected (GlassWire-style: the graph and the
    /// bottom dashboard narrow to that app) or the selection is cleared (null).</summary>
    public event Action<Row?>? AppSelected;

    /// <summary>The dimension the panel is currently listing (0 apps · 1 hosts · 2 types · 3 countries).</summary>
    public int CurrentDimension => DimCombo?.SelectedIndex ?? 0;

    /// <summary>Opacity of the down (in) column; lowered when sorting by outbound only.</summary>
    public static readonly DependencyProperty DownColumnOpacityProperty = DependencyProperty.Register(
        nameof(DownColumnOpacity), typeof(double), typeof(FilterPanel), new PropertyMetadata(1.0));

    /// <summary>Opacity of the up (out) column; lowered when sorting by inbound only.</summary>
    public static readonly DependencyProperty UpColumnOpacityProperty = DependencyProperty.Register(
        nameof(UpColumnOpacity), typeof(double), typeof(FilterPanel), new PropertyMetadata(1.0));

    public double DownColumnOpacity
    {
        get => (double)GetValue(DownColumnOpacityProperty);
        set => SetValue(DownColumnOpacityProperty, value);
    }

    public double UpColumnOpacity
    {
        get => (double)GetValue(UpColumnOpacityProperty);
        set => SetValue(UpColumnOpacityProperty, value);
    }

    private UsageViewModel? _vm;

    public FilterPanel()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        // The row-select hint is (re)computed on Refresh, but the engine can disconnect
        // without one — gate it again at show time so a stale hint never advertises
        // clicks the refusal branch would silently bounce.
        List.ToolTipOpening += (_, e) =>
        {
            if (DimCombo.SelectedIndex != 0 || CanFocusApps?.Invoke() == false) e.Handled = true;
        };
    }

    // ---- view-model wiring ----

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        Attach(e.NewValue as UsageViewModel);
        Refresh();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        Attach(DataContext as UsageViewModel); // re-attach after an Unloaded detach
        Refresh();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e) => Attach(null);

    private void Attach(UsageViewModel? vm)
    {
        if (ReferenceEquals(_vm, vm)) return;
        if (_vm is not null) _vm.PropertyChanged -= OnVmPropertyChanged;
        _vm = vm;
        if (_vm is not null) _vm.PropertyChanged += OnVmPropertyChanged;
    }

    private void OnVmPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        // The VM replaces the collections wholesale on every load.
        if (e.PropertyName is nameof(UsageViewModel.Apps) or nameof(UsageViewModel.Hosts)
            or nameof(UsageViewModel.Types) or nameof(UsageViewModel.Countries))
            Refresh();
    }

    // ---- header controls ----

    private void OnFilterChanged(object sender, SelectionChangedEventArgs e)
    {
        // Only the dimension dropdown changes which column is redundant; the WAN/LAN one doesn't.
        // Browsing another dimension keeps the app focus (only the row highlight is
        // dimension-specific) — same principle as closing the panel: the chip remains
        // the affordance, and returning to Applications re-highlights the row.
        if (ReferenceEquals(sender, DimCombo)) DimensionChanged?.Invoke(DimCombo.SelectedIndex);
        Refresh();
    }

    private void OnDirectionChanged(object sender, SelectionChangedEventArgs e)
    {
        int dir = ((ComboBox)sender).SelectedIndex; // 0 in+out · 1 in · 2 out
        DownColumnOpacity = dir == 2 ? 0.35 : 1.0;
        UpColumnOpacity = dir == 1 ? 0.35 : 1.0;
        Refresh();
    }

    private void OnSearchToggled(object sender, RoutedEventArgs e)
    {
        if (SearchOverlay is null) return;
        bool on = SearchToggle.IsChecked == true;
        SearchOverlay.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        if (on) SearchBox.Focus();
        else if (SearchBox.Text.Length > 0) SearchBox.Clear(); // TextChanged re-applies the filter
    }

    private void OnSearchChanged(object sender, TextChangedEventArgs e) => Refresh();

    private void OnSearchKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape) SearchToggle.IsChecked = false; // Unchecked → OnSearchToggled
    }

    // Closing the panel keeps the app focus: the dashboard chip stays visible as the
    // affordance (and its ✕ clears), matching what the toolbar toggle does.
    private void OnClose(object sender, RoutedEventArgs e) => CloseRequested?.Invoke();

    // ---- application focus (click a row to narrow the graph + dashboard to that app) ----

    private string? _appFilterId;   // the focused app, kept across refreshes/searches/sorts
    private bool _syncingSelection; // suppresses SelectionChanged while code restores the row

    /// <summary>Host-provided gate: false while the connected engine cannot serve app-filtered
    /// series, so rows must not take (and visually keep) a focus that would do nothing.</summary>
    public Func<bool>? CanFocusApps { get; set; }

    /// <summary>Clear the app focus (and the row highlight) — e.g. from the dashboard chip.</summary>
    public void ClearAppSelection() => SelectApp(null);

    /// <summary>Adopt an app focus that lives in the view-model (e.g. after a theme/language
    /// reskin rebuilt this panel while a filter was active) without re-raising events.</summary>
    public void AdoptAppSelection(string? appId)
    {
        _appFilterId = string.IsNullOrEmpty(appId) ? null : appId;
        Refresh(); // RestoreAppSelection re-highlights the row when it is listed
    }

    private void SelectApp(Row? row)
    {
        string? id = row?.AppId is { Length: > 0 } v ? v : null;
        bool changed = !string.Equals(_appFilterId, id, StringComparison.OrdinalIgnoreCase);
        _appFilterId = id;
        if (id is null && List is not null && List.SelectedItem is not null)
        {
            _syncingSelection = true;
            try { List.SelectedItem = null; }
            finally { _syncingSelection = false; }
        }
        if (changed) AppSelected?.Invoke(id is null ? null : row);
    }

    private void OnRowSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_syncingSelection) return;
        // Only application rows carry a graph filter, and only when the engine supports it;
        // anywhere else a selection must not stick (it would promise a focus that does nothing).
        if (DimCombo.SelectedIndex != 0 || (List.SelectedItem is not null && CanFocusApps?.Invoke() == false))
        {
            if (List.SelectedItem is not null)
            {
                _syncingSelection = true;
                try
                {
                    // Bounce the refused click back to the still-active focus's row (if any),
                    // so the highlight keeps mirroring the filter instead of vanishing.
                    List.SelectedItem = null;
                    if (DimCombo.SelectedIndex == 0 && List.ItemsSource is List<Row> rows)
                        RestoreAppSelection(rows);
                }
                finally { _syncingSelection = false; }
            }
            return;
        }
        SelectApp(List.SelectedItem as Row);
    }

    /// <summary>Clicking the already-selected row deselects it (clears the app focus) —
    /// a plain ListBox would keep it selected forever.</summary>
    private void OnRowPreviewMouseDown(object sender, MouseButtonEventArgs e)
    {
        if (List.ContainerFromElement((DependencyObject)e.OriginalSource) is ListBoxItem item
            && item.IsSelected)
        {
            item.IsSelected = false; // fires SelectionChanged → SelectApp(null)
            e.Handled = true;
        }
    }

    /// <summary>Re-select the focused app's row after the list was rebuilt (reload/sort/search).
    /// The focus survives even when the row is filtered out of the visible list. Must run
    /// with <see cref="_syncingSelection"/> held by the caller (Refresh's rebuild guard).</summary>
    private void RestoreAppSelection(List<Row> rows)
    {
        if (_appFilterId is null || DimCombo.SelectedIndex != 0) return;
        List.SelectedItem = rows.FirstOrDefault(
            r => string.Equals(r.AppId, _appFilterId, StringComparison.OrdinalIgnoreCase));
    }

    // ---- column sort (click a header to sort by it) ----
    // "" = follow the direction dropdown (default); otherwise name / in / out.
    private string _sortKey = "";
    private bool _sortAsc;

    private void OnSortName(object sender, RoutedEventArgs e) => ToggleSort("name", defaultAsc: true);
    private void OnSortIn(object sender, RoutedEventArgs e) => ToggleSort("in", defaultAsc: false);
    private void OnSortOut(object sender, RoutedEventArgs e) => ToggleSort("out", defaultAsc: false);

    private void ToggleSort(string key, bool defaultAsc)
    {
        if (_sortKey == key) _sortAsc = !_sortAsc;
        else { _sortKey = key; _sortAsc = defaultAsc; }
        Refresh();
    }

    private void UpdateSortArrows()
    {
        if (NameArrow is null) return;
        string Arrow(string k) => _sortKey == k ? (_sortAsc ? " ▲" : " ▼") : "";
        NameArrow.Text = Arrow("name");
        InArrow.Text = Arrow("in") == "" ? "" : (_sortAsc ? "▲ " : "▼ ");
        OutArrow.Text = Arrow("out") == "" ? "" : (_sortAsc ? "▲ " : "▼ ");
    }

    // ---- list building ----

    /// <summary>Rebuilds the visible list from the active dimension + filters.</summary>
    private void Refresh()
    {
        if (List is null) return; // selection events fired during InitializeComponent

        int dim = DimCombo.SelectedIndex;    // 0 apps · 1 hosts · 2 types · 3 countries
        int wanLan = WanCombo.SelectedIndex; // 0 both · 1 LAN · 2 WAN
        int dir = DirCombo.SelectedIndex;    // 0 in+out · 1 in · 2 out
        string search = SearchBox.Text.Trim();

        IEnumerable<Row> rows = dim switch
        {
            1 => (_vm?.Hosts ?? Enumerable.Empty<HostUsage>())
                .Where(h => MatchesWanLan(wanLan, h.Geo.IsLocal || IsPrivateAddress(h.RemoteAddress)))
                .Select(h => new Row
                {
                    Name = h.Host, FlagCode = h.Geo.CountryCode, HasFlagSlot = true,
                    BytesIn = h.BytesIn, BytesOut = h.BytesOut,
                }),
            2 => (_vm?.Types ?? Enumerable.Empty<TrafficTypeUsage>())
                .Select(t => new Row
                {
                    Name = t.TypeName, Glyph = "\uE9D9",
                    BytesIn = t.BytesIn, BytesOut = t.BytesOut,
                }),
            3 => (_vm?.Countries ?? Enumerable.Empty<CountryUsage>())
                .Where(c => MatchesWanLan(wanLan, c.IsLocal || string.IsNullOrEmpty(c.CountryCode)))
                .Select(c => new Row
                {
                    Name = string.IsNullOrEmpty(c.CountryCode)
                        ? Loc.S(c.IsLocal ? "L.Filter.LocalNetwork" : "L.Filter.Unknown")
                        : CountryName.Localized(c.CountryCode, c.DisplayName),
                    FlagCode = c.CountryCode, HasFlagSlot = true, CodeBadge = c.DisplayCode,
                    BytesIn = c.BytesIn, BytesOut = c.BytesOut,
                }),
            _ => (_vm?.Apps ?? Enumerable.Empty<AppUsage>())
                .Select(a => new Row
                {
                    Name = a.App.Name, IconPath = a.App.ExecutablePath, IsApp = true,
                    AppId = a.App.Id,
                    BytesIn = a.BytesIn, BytesOut = a.BytesOut,
                }),
        };

        if (search.Length > 0)
            rows = rows.Where(r => r.Name.Contains(search, StringComparison.OrdinalIgnoreCase));

        // A clicked column header overrides the direction dropdown's default sort.
        IEnumerable<Row> sorted = _sortKey switch
        {
            "name" => _sortAsc ? rows.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase)
                               : rows.OrderByDescending(r => r.Name, StringComparer.OrdinalIgnoreCase),
            "in" => _sortAsc ? rows.OrderBy(r => r.BytesIn) : rows.OrderByDescending(r => r.BytesIn),
            "out" => _sortAsc ? rows.OrderBy(r => r.BytesOut) : rows.OrderByDescending(r => r.BytesOut),
            _ => dir switch
            {
                1 => rows.OrderByDescending(r => r.BytesIn),
                2 => rows.OrderByDescending(r => r.BytesOut),
                _ => rows.OrderByDescending(r => r.BytesIn + r.BytesOut),
            },
        };
        var list = sorted.ToList();
        UpdateSortArrows();

        // Replacing ItemsSource makes the Selector drop the old selection and raise
        // SelectionChanged synchronously (the new Row objects are never reference-equal);
        // without the guard that callback would read SelectedItem == null and destroy the
        // app focus on every rebuild (each search keystroke, sort click, dropdown change).
        _syncingSelection = true;
        try
        {
            List.ItemsSource = list;
            RestoreAppSelection(list);
        }
        finally { _syncingSelection = false; }
        // Row clicks only mean something on the Applications list with a capable engine —
        // say so there, only there.
        List.ToolTip = dim == 0 && CanFocusApps?.Invoke() != false ? Loc.S("L.Filter.RowSelectHint") : null;
        ListLabel.Text = Loc.S(dim switch
        {
            1 => "L.Filter.HeaderHosts",
            2 => "L.Filter.HeaderTrafficTypes",
            3 => "L.Filter.HeaderCountries",
            _ => "L.Filter.HeaderApplications",
        });
        EmptyNote.Visibility = list.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        // Apps and traffic types carry no per-item WAN/LAN split — say so instead of guessing.
        SplitNote.Visibility = wanLan != 0 && dim is 0 or 2 ? Visibility.Visible : Visibility.Collapsed;
        OneChinaInfo.Visibility = dim == 3 ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>Applies the WAN/LAN dropdown to an entry's locality flag.</summary>
    private static bool MatchesWanLan(int wanLan, bool isLan)
        => wanLan == 0 || (wanLan == 1) == isLan;

    /// <summary>
    /// True for private / local remote addresses — RFC1918 (10/8, 172.16/12,
    /// 192.168/16), loopback and 169.254/16 link-local IPv4; loopback, fe80::/10
    /// link-local and fc00::/7 unique-local IPv6. Unparseable input counts as public.
    /// </summary>
    private static bool IsPrivateAddress(string address)
    {
        if (!IPAddress.TryParse(address, out var ip)) return false;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && (b[1] & 0xF0) == 16)
                || (b[0] == 192 && b[1] == 168)
                || b[0] == 127
                || (b[0] == 169 && b[1] == 254);
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal) return true;
            var b = ip.GetAddressBytes();
            return (b[0] & 0xFE) == 0xFC; // fc00::/7 unique-local
        }

        return false;
    }

    /// <summary>One display row of the filter list, shared by all four dimensions.</summary>
    public sealed class Row
    {
        public string Name { get; init; } = "";

        /// <summary>Stable application id (Applications rows) — the graph-filter key.</summary>
        public string AppId { get; init; } = "";

        /// <summary>Executable path fed to the AppIcon converter (Applications rows).</summary>
        public string IconPath { get; init; } = "";

        /// <summary>ISO country code fed to the Flag converter (Hosts / Countries rows).</summary>
        public string FlagCode { get; init; } = "";

        /// <summary>Segoe Fluent glyph shown instead of an icon (Traffic-type rows).</summary>
        public string Glyph { get; init; } = "";

        /// <summary>One-China display-code badge (Countries rows).</summary>
        public string CodeBadge { get; init; } = "";

        /// <summary>True on Applications rows: keeps the 16 px icon slot even for
        /// icon-less binaries so names stay aligned.</summary>
        public bool IsApp { get; init; }

        /// <summary>True on Hosts / Countries rows: reserves the flag slot.</summary>
        public bool HasFlagSlot { get; init; }

        public long BytesIn { get; init; }
        public long BytesOut { get; init; }
    }
}
