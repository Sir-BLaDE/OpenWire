using System.Diagnostics;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using OpenWire.App.Services;
using OpenWire.Core.Models;

namespace OpenWire.App.ViewModels;

public enum Section { Traffic, Analytics, Firewall, Alerts, Scanner, Hardware, Settings }

/// <summary>Root view-model: shell state, headline dashboard status, and the
/// screen view-models. Mirrors GlassWire's five top tabs (Traffic / Firewall /
/// Alerts / Scanner / Hardware) plus a Settings pane.</summary>
public partial class MainViewModel : ObservableObject
{
    private readonly EngineClient _client;

    [ObservableProperty] private bool _isConnected;
    [ObservableProperty] private Section _currentSection = Section.Traffic;
    [ObservableProperty] private ObservableObject? _currentView;

    [ObservableProperty] private string _machineName = Environment.MachineName;
    [ObservableProperty] private string _engineVersion = "";

    [ObservableProperty] private int _unreadAlerts;
    [ObservableProperty] private int _onlineDevices;
    [ObservableProperty] private string _firewallModeText = "Off";
    [ObservableProperty] private bool _canEnforceFirewall;

    public TrafficViewModel Traffic { get; }
    public AnalyticsViewModel Analytics { get; }
    public FirewallViewModel Firewall { get; }
    public AlertsViewModel Alerts { get; }
    public ThingsViewModel Scanner { get; }
    public HardwareViewModel Hardware { get; }
    public SettingsViewModel Settings { get; }

    public EngineClient Client => _client;

    public MainViewModel(EngineClient client)
    {
        _client = client;
        Traffic = new TrafficViewModel(client);
        Analytics = new AnalyticsViewModel(client);
        Firewall = new FirewallViewModel(client);
        Alerts = new AlertsViewModel(client);
        Scanner = new ThingsViewModel(client);
        Hardware = new HardwareViewModel(client);
        Settings = new SettingsViewModel(client);
        CurrentView = Traffic;

        client.ConnectionChanged += OnConnectionChanged;
        client.LiveTick += OnLiveTick;
        client.StatusChanged += e => ApplyStatus(e.Status);
        client.AlertRaised += e =>
        {
            UnreadAlerts++;
            Alerts.OnAlertRaised(e.Alert);
            if (e.Alert.Kind == AlertKind.NewApp)
                Traffic.Graph.NotifyNewApp(e.Alert.AppName ?? "New app");
        };
        client.DeviceChanged += e => Scanner.OnDeviceChanged(e.Device);
    }

    private void OnConnectionChanged(bool connected)
    {
        IsConnected = connected;
        if (connected) _ = InitializeAsync();
    }

    private async Task InitializeAsync()
    {
        try
        {
            var hello = await _client.HelloAsync();
            EngineVersion = hello.EngineVersion;
            CanEnforceFirewall = hello.CanEnforceFirewall;
            // A reconnect can land on an older engine (service rollback): an app filter it
            // cannot serve must not keep labelling the machine-wide series as one app's data.
            Traffic.DropAppFilterIfUnsupported(hello.EngineVersion);
            ApplyStatus((await _client.GetStatusAsync()).Status);
            await ActivateSectionAsync(CurrentSection);
        }
        catch { /* transient during (re)connect */ }
    }

    private void OnLiveTick(Core.Ipc.LiveTickEvent e)
        => Traffic.PushTick(e.Sample.Time, e.DownloadBytesPerSec, e.UploadBytesPerSec, e.Apps);

    private void ApplyStatus(EngineStatus s)
    {
        MachineName = s.MachineName;
        Traffic.OnStatus(s); // the Traffic tab owns the bottom dashboard numbers

        UnreadAlerts = s.UnreadAlertCount;
        OnlineDevices = s.OnlineDeviceCount;
        FirewallModeText = FormatMode(s.FirewallMode);
        CanEnforceFirewall = s.CanEnforceFirewall;
    }

    private static string FormatMode(FirewallMode m) => m switch
    {
        FirewallMode.Off => "Firewall off",
        FirewallMode.ClickToBlock => "Click to block",
        FirewallMode.AskToConnect => "Ask to connect",
        _ => m.ToString(),
    };

    partial void OnCurrentSectionChanged(Section value)
    {
        CurrentView = value switch
        {
            Section.Traffic => Traffic,
            Section.Analytics => Analytics,
            Section.Firewall => Firewall,
            Section.Alerts => Alerts,
            Section.Scanner => Scanner,
            Section.Hardware => Hardware,
            Section.Settings => Settings,
            _ => Traffic,
        };
        if (IsConnected) _ = ActivateSectionAsync(value);
        if (value == Section.Alerts) UnreadAlerts = 0;
    }

    private async Task ActivateSectionAsync(Section value)
    {
        try
        {
            switch (value)
            {
                case Section.Traffic: await Traffic.LoadAsync(); break;
                case Section.Analytics: await Analytics.LoadAsync(); break;
                case Section.Firewall: await Firewall.LoadAsync(); break;
                case Section.Alerts: await Alerts.LoadAsync(); break;
                case Section.Scanner: await Scanner.LoadAsync(); break;
                case Section.Hardware: await Hardware.LoadAsync(); break;
                case Section.Settings: await Settings.LoadAsync(); break;
            }
        }
        catch { /* ignore transient load errors */ }
    }

    [RelayCommand] private void ShowAlerts() => CurrentSection = Section.Alerts;
    [RelayCommand] private void ShowSettings() => CurrentSection = Section.Settings;

    [RelayCommand]
    private void StartEngine()
    {
        try { OpenWire.App.Services.EngineLauncher.SpawnService(runas: true); }
        catch { /* user declined UAC or exe not found */ }
    }
}
