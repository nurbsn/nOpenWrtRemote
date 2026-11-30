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

    public void RefreshState()
    {
        var proxy = _connectionManager.ActiveProxy;
        var session = _connectionManager.ActiveSession;
        if (proxy is not null && session is { IsConnected: true })
        {
            AllowedBaseUrl = proxy.BaseUrl;
            EntryUrl = proxy.EntryUrl;
            TunnelBadge = $"E2EE • {session.LatencyMs} ms";
            CacheStats = $"Cache: {proxy.CacheHits} hit";
        }
        else
        {
            AllowedBaseUrl = "http://127.0.0.1";
            EntryUrl = "about:blank";
            TunnelBadge = Loc["TunnelNoActive"];
            CacheStats = "Cache: 0";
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
