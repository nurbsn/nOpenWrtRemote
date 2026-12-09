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
    [ObservableProperty] private string _macroOutput = string.Empty;
    [ObservableProperty] private bool _hasMacroOutput;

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
    private async Task ToggleWifiAsync() =>
        await RunMacroAsync(
            Loc["MacroWifiToggleBtn"],
            "if uci -q get wireless.@wifi-device[0].disabled | grep -q '^1$'; then " +
            "for s in $(uci show wireless | sed -n 's/^\\(wireless\\.[^.=]*\\)=wifi-device$/\\1/p'); do uci set \"$s.disabled=0\"; done; " +
            "uci commit wireless; wifi reload; echo 'Wi-Fi: ON'; " +
            "else " +
            "for s in $(uci show wireless | sed -n 's/^\\(wireless\\.[^.=]*\\)=wifi-device$/\\1/p'); do uci set \"$s.disabled=1\"; done; " +
            "uci commit wireless; wifi reload; echo 'Wi-Fi: OFF'; fi");

    [RelayCommand]
    private async Task WifiStatusAsync() =>
        await RunMacroAsync(
            Loc["MacroWifiStatusBtn"],
            "iwinfo 2>/dev/null | grep -E 'ESSID|Signal|Bit Rate' ; echo '--- DHCP ---' ; cat /tmp/dhcp.leases 2>/dev/null | awk '{print $3, $4}'");

    [RelayCommand]
    private async Task RestartNetworkAsync() =>
        await RunMacroAsync(
            Loc["MacroRestartNetBtn"],
            "/etc/init.d/network restart && echo 'Network restarted'",
            confirmMessage: Loc["MacroConfirmNet"]);

    [RelayCommand]
    private async Task RestartFirewallAsync() =>
        await RunMacroAsync(
            Loc["MacroRestartFwBtn"],
            "/etc/init.d/firewall restart && echo 'Firewall restarted'");

    [RelayCommand]
    private async Task PingTestAsync() =>
        await RunMacroAsync(
            Loc["MacroPingBtn"],
            "ping -c 3 -W 2 1.1.1.1");

    [RelayCommand]
    private async Task RebootRouterAsync() =>
        await RunMacroAsync(
            Loc["MacroRebootBtn"],
            "reboot && echo 'Rebooting...'",
            confirmMessage: Loc["MacroConfirmReboot"]);

    [RelayCommand]
    private async Task RunCustomMacroAsync()
    {
        var page = Shell.Current?.CurrentPage;
        if (page is null) return;
        string? cmd = await page.DisplayPromptAsync(
            Loc["MacroCustomBtn"],
            Loc["MacroCustomPrompt"],
            accept: Loc["MacroRunAccept"],
            cancel: Loc["CancelBtn"],
            placeholder: "df -h");
        if (!string.IsNullOrWhiteSpace(cmd))
            await RunMacroAsync(cmd.Trim(), cmd.Trim());
    }

    private async Task RunMacroAsync(string label, string command, string? confirmMessage = null)
    {
        if (IsBusy) return;
        if (_connectionManager.ActiveSession is not { IsConnected: true } session)
        {
            MacroOutput = Loc["TunnelNoActive"];
            HasMacroOutput = true;
            return;
        }

        var profile = _connectionManager.ActiveProfile;
        string user = string.IsNullOrWhiteSpace(profile?.LuciUsername) ? "root" : profile.LuciUsername;
        string? pwd = profile is not null ? await _store.GetLuciPasswordAsync(profile.RouterPubHex) : null;
        if (string.IsNullOrEmpty(pwd))
        {
            ShowCredentialsForm = true;
            CredentialsMessage = Loc["MacroNeedCreds"];
            MacroOutput = Loc["MacroNeedCreds"];
            HasMacroOutput = true;
            return;
        }

        if (!string.IsNullOrEmpty(confirmMessage))
        {
            var page = Shell.Current?.CurrentPage;
            if (page is not null)
            {
                bool ok = await page.DisplayAlertAsync(label, confirmMessage, Loc["MacroRunAccept"], Loc["CancelBtn"]);
                if (!ok) return;
            }
        }

        IsBusy = true;
        MacroOutput = $"> {label}...";
        HasMacroOutput = true;
        try
        {
            var (exitCode, output) = await E2eeSshRunner.RunCommandAsync(session, user, pwd, command);
            MacroOutput = string.IsNullOrWhiteSpace(output)
                ? $"[{label}] exit={exitCode}"
                : $"[{label}] (exit={exitCode})\n{output}";
        }
        catch (Exception ex)
        {
            MacroOutput = $"[{label}] Error: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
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
