using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using nOpenWrtRemote.App.Services;

namespace nOpenWrtRemote.App.ViewModels;

public partial class RemoteLuciViewModel : ObservableObject
{
    private readonly ConnectionManager _connectionManager;
    private readonly RouterStoreService _store;

    public RemoteLuciViewModel(
        ConnectionManager connectionManager,
        RouterStoreService store,
        LocalizationService loc)
    {
        _connectionManager = connectionManager;
        _store = store;
        Loc = loc;
    }

    public LocalizationService Loc { get; }

    [ObservableProperty] private string _entryUrl = "about:blank";
    [ObservableProperty] private string _allowedBaseUrl = "http://127.0.0.1";
    [ObservableProperty] private string _tunnelBadge = "E2EE";
    [ObservableProperty] private string _cacheStats = "Cache: 0";
    [ObservableProperty] private bool _isTunnelConnected;
    [ObservableProperty] private bool _isReconnecting;

    public event Action? TunnelReconnected;

    public void RefreshState()
    {
        var proxy = _connectionManager.ActiveProxy;
        var session = _connectionManager.ActiveSession;
        if (proxy is not null && session is { IsConnected: true })
        {
            IsTunnelConnected = true;
            AllowedBaseUrl = proxy.BaseUrl;
            EntryUrl = proxy.EntryUrl;
            TunnelBadge = $"E2EE • {session.LatencyMs} ms";
            CacheStats = $"Cache: {proxy.CacheHits} hit";
        }
        else
        {
            IsTunnelConnected = false;
            AllowedBaseUrl = "http://127.0.0.1";
            EntryUrl = "about:blank";
            TunnelBadge = Loc["TunnelNoActive"];
            CacheStats = "Cache: 0";
        }
    }

    [RelayCommand]
    private async Task ReconnectAsync()
    {
        if (IsReconnecting)
            return;

        var profile = _connectionManager.ActiveProfile
                      ?? _connectionManager.LastProfile
                      ?? (await _store.LoadRoutersAsync()).FirstOrDefault();
        if (profile is null)
        {
            TunnelBadge = Loc["NoRoutersTitle"];
            return;
        }

        IsReconnecting = true;
        TunnelBadge = Loc["ReconnectingMsg"];
        try
        {
            await _connectionManager.ConnectRouterAsync(profile);
            RefreshState();
            TunnelReconnected?.Invoke();
        }
        catch (Exception ex)
        {
            IsTunnelConnected = false;
            TunnelBadge = $"{Loc["TunnelNoActive"]}: {ex.Message}";
        }
        finally
        {
            IsReconnecting = false;
        }
    }

    public async Task<(string Username, string? Password)> GetSavedCredentialsAsync()
    {
        var profile = _connectionManager.ActiveProfile;
        if (profile is null)
            return ("root", null);
        string user = string.IsNullOrWhiteSpace(profile.LuciUsername) ? "root" : profile.LuciUsername;
        string? pwd = await _store.GetLuciPasswordAsync(profile.RouterPubHex);
        return (user, pwd);
    }

    [RelayCommand]
    private async Task BackToDashboardAsync()
    {
        await Shell.Current.GoToAsync("..");
    }
}
