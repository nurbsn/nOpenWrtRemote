using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using nOpenWrtRemote.App.Services;
using nOpenWrtRemote.Core.Network;

namespace nOpenWrtRemote.App.ViewModels;

public partial class DashboardViewModel : ObservableObject
{
    private readonly ConnectionManager _connectionManager;
    private readonly RouterStoreService _store;

    public DashboardViewModel(
        ConnectionManager connectionManager,
        RouterStoreService store,
        LocalizationService loc)
    {
        _connectionManager = connectionManager;
        _store = store;
        Loc = loc;
        _statusBanner = loc["TunnelActive"];
    }

    public LocalizationService Loc { get; }

    [ObservableProperty] private string _routerName = "OpenWrt";
    [ObservableProperty] private string _model = "-";
    [ObservableProperty] private string _release = "-";
    [ObservableProperty] private string _uptime = "-";
    [ObservableProperty] private string _load = "-";
    [ObservableProperty] private string _ramSummary = "-";
    [ObservableProperty] private double _ramProgress;
    [ObservableProperty] private string _wanStatus = "-";
    [ObservableProperty] private string _clientsCount = "-";
    [ObservableProperty] private string _latencyText = "-";
    [ObservableProperty] private string _statusBanner;
    [ObservableProperty] private bool _isBusy;

    [ObservableProperty] private string _luciUsername = "root";
    [ObservableProperty] private string _luciPassword = string.Empty;
    [ObservableProperty] private bool _hasSavedLuciPassword;
    [ObservableProperty] private bool _showCredentialsForm;
    [ObservableProperty] private string _credentialsMessage = string.Empty;

    [RelayCommand]
    public async Task LoadTelemetryAsync()
    {
        if (_connectionManager.ActiveSession is not { IsConnected: true } session)
        {
            StatusBanner = Loc["TunnelNoActive"];
            return;
        }

        IsBusy = true;
        try
        {
            var profile = _connectionManager.ActiveProfile;
            RouterName = profile?.Name ?? "OpenWrt";
            LuciUsername = string.IsNullOrWhiteSpace(profile?.LuciUsername) ? "root" : profile.LuciUsername;

            string? savedPwd = profile is not null
                ? await _store.GetLuciPasswordAsync(profile.RouterPubHex)
                : null;
            HasSavedLuciPassword = !string.IsNullOrEmpty(savedPwd);

            if (string.IsNullOrWhiteSpace(_connectionManager.ActiveUbusSessionId) &&
                !string.IsNullOrEmpty(savedPwd))
            {
                await TryLoginUbusAsync(session, LuciUsername, savedPwd);
            }

            var snap = await UbusClient.FetchTelemetryAsync(session, _connectionManager.ActiveUbusSessionId);
            if (snap.Model == "-" && !string.IsNullOrEmpty(savedPwd))
            {
                if (await TryLoginUbusAsync(session, LuciUsername, savedPwd))
                    snap = await UbusClient.FetchTelemetryAsync(session, _connectionManager.ActiveUbusSessionId);
            }

            Model = snap.Model;
            Release = snap.OpenWrtRelease;
            Uptime = FormatUptime(snap.UptimeSeconds);
            Load = $"{snap.Load1Min:0.00} / {snap.Load5Min:0.00}";
            RamSummary = snap.TotalRamMb > 0
                ? $"{snap.TotalRamMb - snap.FreeRamMb} / {snap.TotalRamMb} MB ({snap.RamUsedPercent:0.#}%)"
                : "-";
            RamProgress = snap.RamUsedPercent / 100.0;
            WanStatus = snap.WanUp ? Loc.Format("WanConnectedFmt", snap.WanIp) : Loc["WanDisconnected"];
            ClientsCount = snap.ConnectedDevicesCount.ToString();
            LatencyText = $"{snap.LatencyMs} ms";

            if (Model == "-")
            {
                StatusBanner = Loc["TunnelNeedCreds"];
                if (!HasSavedLuciPassword)
                    ShowCredentialsForm = true;
            }
            else
            {
                StatusBanner = $"E2EE AES-256-GCM • {snap.Hostname}";
            }
        }
        catch (Exception ex)
        {
            StatusBanner = $"ubus error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task<bool> TryLoginUbusAsync(TunnelSession session, string username, string password)
    {
        try
        {
            _connectionManager.ActiveUbusSessionId = await UbusClient.LoginAsync(session, username, password);
            CredentialsMessage = string.Empty;
            return true;
        }
        catch
        {
            _connectionManager.ActiveUbusSessionId = null;
            CredentialsMessage = Loc["CredsInvalidMsg"];
            return false;
        }
    }

    [RelayCommand]
    private void ToggleCredentialsForm()
    {
        ShowCredentialsForm = !ShowCredentialsForm;
        CredentialsMessage = string.Empty;
    }

    [RelayCommand]
    private async Task SaveLuciCredentialsAsync()
    {
        var profile = _connectionManager.ActiveProfile;
        if (profile is null)
            return;

        string user = string.IsNullOrWhiteSpace(LuciUsername) ? "root" : LuciUsername.Trim();
        profile.LuciUsername = user;
        await _store.UpsertRouterAsync(profile);
        await _store.SetLuciPasswordAsync(profile.RouterPubHex, LuciPassword);

        HasSavedLuciPassword = !string.IsNullOrEmpty(LuciPassword);
        _connectionManager.ActiveUbusSessionId = null;

        if (_connectionManager.ActiveSession is { IsConnected: true } session && !string.IsNullOrEmpty(LuciPassword))
        {
            bool ok = await TryLoginUbusAsync(session, user, LuciPassword);
            if (ok)
            {
                CredentialsMessage = Loc["CredsSavedMsg"];
                ShowCredentialsForm = false;
                LuciPassword = string.Empty;
                await LoadTelemetryAsync();
            }
        }
        else
        {
            CredentialsMessage = Loc["CredsSavedMsg"];
        }
    }

    [RelayCommand]
    private async Task ClearLuciCredentialsAsync()
    {
        var profile = _connectionManager.ActiveProfile;
        if (profile is null)
            return;

        await _store.SetLuciPasswordAsync(profile.RouterPubHex, null);
        _connectionManager.ActiveUbusSessionId = null;
        LuciPassword = string.Empty;
        HasSavedLuciPassword = false;
        CredentialsMessage = Loc["CredsClearedMsg"];
    }

    [RelayCommand]
    private async Task OpenFullLuciAsync()
    {
        await Shell.Current.GoToAsync("luci");
    }

    [RelayCommand]
    private async Task OpenSshConsoleAsync()
    {
        await Shell.Current.GoToAsync("ssh");
    }

    [RelayCommand]
    private async Task DisconnectAsync()
    {
        await _connectionManager.DisconnectAsync();
        await Shell.Current.GoToAsync("..");
    }

    private static string FormatUptime(long seconds)
    {
        var ts = TimeSpan.FromSeconds(seconds);
        return ts.Days > 0 ? $"{ts.Days}d {ts.Hours}h {ts.Minutes}m" : $"{ts.Hours}h {ts.Minutes}m";
    }
}
