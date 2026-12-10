using System.Collections.ObjectModel;
using System.Text;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using nOpenWrtRemote.App.Services;
using nOpenWrtRemote.Core.Models;
using nOpenWrtRemote.Core.Network;

namespace nOpenWrtRemote.App.ViewModels;

public partial class MacroRowViewModel : ObservableObject
{
    public MacroRowViewModel(MacroItem item)
    {
        Item = item;
    }

    public MacroItem Item { get; }
    public string Id => Item.Id;
    public string Name => Item.Name;

    [ObservableProperty] private string _statusText = "-";
    [ObservableProperty] private Color _statusColor = Color.FromArgb("#64748B");

    public void ApplyStatusOutput(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            StatusText = "-";
            StatusColor = Color.FromArgb("#64748B");
            return;
        }

        string line = raw.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(line))
        {
            StatusText = "-";
            StatusColor = Color.FromArgb("#64748B");
            return;
        }

        int sep = line.IndexOf('|');
        if (sep > 0)
        {
            string state = line[..sep].Trim().ToUpperInvariant();
            string text = line[(sep + 1)..].Trim();
            StatusText = string.IsNullOrEmpty(text) ? state : text;
            StatusColor = state switch
            {
                "ON" or "OK" => Color.FromArgb("#22C55E"),
                "WARN" => Color.FromArgb("#FBBF24"),
                "OFF" or "ERR" or "ERROR" => Color.FromArgb("#EF4444"),
                _ => Color.FromArgb("#38BDF8")
            };
        }
        else
        {
            StatusText = line.Length > 24 ? line[..24] : line;
            StatusColor = Color.FromArgb("#38BDF8");
        }
    }
}

public partial class ClientRowViewModel : ObservableObject
{
    public string Mac { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string IpDisplay { get; set; } = string.Empty;
    [ObservableProperty] private string _connectionBadge = "LAN";
    public string HostapdInterface { get; set; } = string.Empty;
}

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
    [ObservableProperty] private bool _isClientsExpanded;
    [ObservableProperty] private string _clientsChevron = "▸";

    public ObservableCollection<MacroRowViewModel> Macros { get; } = [];
    public ObservableCollection<ClientRowViewModel> Clients { get; } = [];

    public async Task OnPageAppearingAsync()
    {
        ReloadMacros();
        await LoadTelemetryAsync();
        await RefreshMacroStatusesAsync();
    }

    public void ReloadMacros()
    {
        var saved = _store.LoadMacros();
        var prevStatuses = Macros.ToDictionary(m => m.Id, m => (m.StatusText, m.StatusColor));
        Macros.Clear();
        foreach (var item in saved)
        {
            var row = new MacroRowViewModel(item);
            if (prevStatuses.TryGetValue(item.Id, out var prev))
            {
                row.StatusText = prev.StatusText;
                row.StatusColor = prev.StatusColor;
            }
            Macros.Add(row);
        }
    }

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

            Clients.Clear();
            foreach (var c in snap.Clients)
            {
                string ip = !string.IsNullOrEmpty(c.IpAddress)
                    ? c.IpAddress
                    : (!string.IsNullOrEmpty(c.Ip6Address) ? c.Ip6Address : "-");
                Clients.Add(new ClientRowViewModel
                {
                    Mac = c.Mac,
                    DisplayName = string.IsNullOrWhiteSpace(c.Name) ? (ip != "-" ? ip : c.Mac) : c.Name,
                    IpDisplay = ip,
                    ConnectionBadge = c.ConnectionBadge
                });
            }

            if (IsClientsExpanded)
                await EnrichWifiClientsAsync();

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
    private async Task ToggleClientsExpandedAsync()
    {
        IsClientsExpanded = !IsClientsExpanded;
        ClientsChevron = IsClientsExpanded ? "▾" : "▸";
        if (IsClientsExpanded)
            await EnrichWifiClientsAsync();
    }

    private async Task EnrichWifiClientsAsync()
    {
        if (_connectionManager.ActiveSession is not { IsConnected: true } session)
            return;
        var profile = _connectionManager.ActiveProfile;
        string user = string.IsNullOrWhiteSpace(profile?.LuciUsername) ? "root" : profile.LuciUsername;
        string? pwd = profile is not null ? await _store.GetLuciPasswordAsync(profile.RouterPubHex) : null;
        if (string.IsNullOrEmpty(pwd))
            return;

        try
        {
            const string script = "for h in $(ubus list 'hostapd.*' 2>/dev/null); do echo \"IFACE:$h\"; ubus call \"$h\" get_clients 2>/dev/null; done";
            var (rc, output) = await E2eeSshRunner.RunCommandAsync(session, user, pwd, script);
            if (rc != 0 || string.IsNullOrWhiteSpace(output))
                return;

            var byMac = new Dictionary<string, (string Iface, string Band)>(StringComparer.OrdinalIgnoreCase);
            string currentIface = string.Empty;
            var jsonBuf = new StringBuilder();

            void FlushJson()
            {
                if (string.IsNullOrEmpty(currentIface) || jsonBuf.Length == 0)
                    return;
                try
                {
                    using var doc = JsonDocument.Parse(jsonBuf.ToString());
                    int freq = doc.RootElement.TryGetProperty("freq", out var fEl) ? fEl.GetInt32() : 0;
                    string band = freq >= 5000 ? "Wi-Fi 5G" : (freq >= 2400 ? "Wi-Fi 2.4G" : "Wi-Fi");
                    if (doc.RootElement.TryGetProperty("clients", out var cls) && cls.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in cls.EnumerateObject())
                        {
                            byMac[prop.Name.ToUpperInvariant()] = (currentIface, band);
                        }
                    }
                }
                catch
                {
                    // Ignore malformed hostapd json
                }
                jsonBuf.Clear();
            }

            foreach (string rawLine in output.Split('\n'))
            {
                string line = rawLine.TrimEnd('\r');
                if (line.StartsWith("IFACE:", StringComparison.Ordinal))
                {
                    FlushJson();
                    currentIface = line["IFACE:".Length..].Trim();
                }
                else
                {
                    jsonBuf.AppendLine(line);
                }
            }
            FlushJson();

            foreach (var row in Clients)
            {
                if (byMac.TryGetValue(row.Mac, out var info))
                {
                    row.HostapdInterface = info.Iface;
                    row.ConnectionBadge = info.Band;
                }
            }
        }
        catch
        {
            // Non-fatal enrichment
        }
    }

    [RelayCommand]
    private async Task DisconnectClientAsync(ClientRowViewModel client)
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
            return;
        }

        var page = Shell.Current?.CurrentPage;
        if (page is not null)
        {
            bool ok = await page.DisplayAlertAsync(
                Loc["DisconnectClientTitle"],
                Loc.Format("DisconnectClientConfirmFmt", client.DisplayName, client.Mac),
                Loc["DisconnectClientBtn"],
                Loc["CancelBtn"]);
            if (!ok) return;
        }

        IsBusy = true;
        try
        {
            string macLower = client.Mac.ToLowerInvariant();
            string payload = $"{{\"addr\":\"{macLower}\",\"reason\":5,\"deauth\":true,\"ban_time\":60000}}";
            string cmd = !string.IsNullOrWhiteSpace(client.HostapdInterface)
                ? $"ubus call {client.HostapdInterface} del_client '{payload}' && echo 'Deauthenticated {macLower}'"
                : $"for h in $(ubus list 'hostapd.*' 2>/dev/null); do ubus call \"$h\" del_client '{payload}' 2>/dev/null; done; " +
                  (client.IpDisplay.Contains('.') ? $"ip neigh del {client.IpDisplay} dev br-lan 2>/dev/null || true; " : "") +
                  $"echo 'Disconnected {macLower}'";

            var (rc, output) = await E2eeSshRunner.RunCommandAsync(session, user, pwd, cmd);
            MacroOutput = string.IsNullOrWhiteSpace(output) ? $"[Client {client.Mac}] exit={rc}" : output;
            HasMacroOutput = true;
            await LoadTelemetryAsync();
        }
        catch (Exception ex)
        {
            MacroOutput = $"[Client {client.Mac}] Error: {ex.Message}";
            HasMacroOutput = true;
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task AddMacroAsync()
    {
        await Shell.Current.GoToAsync("macro-editor");
    }

    [RelayCommand]
    private async Task EditMacroAsync(MacroRowViewModel row)
    {
        await Shell.Current.GoToAsync($"macro-editor?macroId={Uri.EscapeDataString(row.Id)}");
    }

    [RelayCommand]
    private async Task DeleteMacroAsync(MacroRowViewModel row)
    {
        var page = Shell.Current?.CurrentPage;
        if (page is not null)
        {
            bool ok = await page.DisplayAlertAsync(
                Loc["DeleteMacroTitle"],
                Loc.Format("DeleteMacroConfirmFmt", row.Name),
                Loc["DeleteBtn"],
                Loc["CancelBtn"]);
            if (!ok) return;
        }

        _store.RemoveMacro(row.Id);
        ReloadMacros();
    }

    [RelayCommand]
    private async Task RunMacroItemAsync(MacroRowViewModel row)
    {
        await RunMacroAsync(row.Name, row.Item.ExecuteScript, row.Item.RequireConfirmation ? Loc["MacroConfirmAction"] : null, row);
    }

    [RelayCommand]
    private async Task RefreshMacroStatusesAsync()
    {
        if (_connectionManager.ActiveSession is not { IsConnected: true } session)
            return;
        var withStatus = Macros.Where(m => !string.IsNullOrWhiteSpace(m.Item.StatusScript)).ToList();
        if (withStatus.Count == 0)
            return;

        var profile = _connectionManager.ActiveProfile;
        string user = string.IsNullOrWhiteSpace(profile?.LuciUsername) ? "root" : profile.LuciUsername;
        string? pwd = profile is not null ? await _store.GetLuciPasswordAsync(profile.RouterPubHex) : null;
        if (string.IsNullOrEmpty(pwd))
            return;

        try
        {
            var sb = new StringBuilder();
            foreach (var m in withStatus)
            {
                sb.Append("echo '___NORT_M_").Append(m.Id).AppendLine("___'");
                sb.AppendLine(m.Item.StatusScript);
            }
            sb.AppendLine("echo '___NORT_M_END___'");

            var (_, output) = await E2eeSshRunner.RunCommandAsync(session, user, pwd, sb.ToString());
            string? currentId = null;
            var buf = new StringBuilder();

            void ApplyCurrent()
            {
                if (currentId is null) return;
                var target = Macros.FirstOrDefault(x => x.Id == currentId);
                target?.ApplyStatusOutput(buf.ToString());
                buf.Clear();
            }

            foreach (string rawLine in output.Split('\n'))
            {
                string line = rawLine.TrimEnd('\r');
                if (line.StartsWith("___NORT_M_", StringComparison.Ordinal) && line.EndsWith("___", StringComparison.Ordinal))
                {
                    ApplyCurrent();
                    string tag = line["___NORT_M_".Length..^3];
                    currentId = tag == "END" ? null : tag;
                }
                else if (currentId is not null)
                {
                    buf.AppendLine(line);
                }
            }
            ApplyCurrent();
        }
        catch
        {
            // Ignore transient status refresh errors
        }
    }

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

    private async Task RunMacroAsync(string label, string command, string? confirmMessage = null, MacroRowViewModel? targetMacro = null)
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

            if (targetMacro is not null && !string.IsNullOrWhiteSpace(targetMacro.Item.StatusScript))
            {
                var (_, stOut) = await E2eeSshRunner.RunCommandAsync(session, user, pwd, targetMacro.Item.StatusScript);
                targetMacro.ApplyStatusOutput(stOut);
            }
            else if (targetMacro is not null)
            {
                targetMacro.ApplyStatusOutput(output);
            }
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
