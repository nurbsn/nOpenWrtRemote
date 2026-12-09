using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using nOpenWrtRemote.App.Services;
using nOpenWrtRemote.Core.Models;

namespace nOpenWrtRemote.App.ViewModels;

public partial class RouterListViewModel : ObservableObject
{
    private readonly RouterStoreService _store;
    private readonly ConnectionManager _connectionManager;
    private readonly BiometricAuthService _biometric;
    private bool _unlocked;

    public RouterListViewModel(
        RouterStoreService store,
        ConnectionManager connectionManager,
        BiometricAuthService biometric,
        LocalizationService loc)
    {
        _store = store;
        _connectionManager = connectionManager;
        _biometric = biometric;
        Loc = loc;

        DeepLinkInbox.ConnectUriReceived += _ =>
        {
            MainThread.BeginInvokeOnMainThread(async () =>
            {
                string? uri = DeepLinkInbox.ConsumePendingConnectUri();
                if (!string.IsNullOrWhiteSpace(uri))
                    await HandleConnectUriAsync(uri);
            });
        };
    }

    public LocalizationService Loc { get; }

    private static void LogInfo(string message)
    {
#if ANDROID
        Android.Util.Log.Info("NORT", message);
#endif
    }

    public ObservableCollection<RouterProfile> Routers { get; } = [];

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _statusMessage = string.Empty;

    [ObservableProperty]
    private bool _hasRouters;

    public async Task InitializeAsync()
    {
        if (_store.BiometricEnabled && !_unlocked)
        {
            bool ok = await _biometric.AuthenticateAsync(
                "Odblokuj nOpenWrtRemote",
                "Potwierdź tożsamość, aby uzyskać dostęp do kluczy Nostr");
            if (!ok)
            {
                StatusMessage = "Wymagana autoryzacja biometryczna.";
                return;
            }
            _unlocked = true;
        }

        await RefreshAsync();

        string? pendingUri = DeepLinkInbox.ConsumePendingPairUri();
        if (!string.IsNullOrWhiteSpace(pendingUri))
        {
            await Shell.Current.GoToAsync($"pair?uri={Uri.EscapeDataString(pendingUri)}");
            return;
        }

        string? pendingConnect = DeepLinkInbox.ConsumePendingConnectUri();
        if (!string.IsNullOrWhiteSpace(pendingConnect))
        {
            await HandleConnectUriAsync(pendingConnect);
        }
    }

    public async Task HandleConnectUriAsync(string connectUri)
    {
        if (IsBusy) return;

        if (_store.BiometricEnabled && !_unlocked)
        {
            bool ok = await _biometric.AuthenticateAsync(
                "Odblokuj nOpenWrtRemote",
                "Potwierdź tożsamość, aby uzyskać dostęp do kluczy Nostr");
            if (!ok)
            {
                StatusMessage = "Wymagana autoryzacja biometryczna.";
                return;
            }
            _unlocked = true;
        }

        if (Routers.Count == 0)
            await RefreshAsync();

        RouterProfile? target = null;
        int qIdx = connectUri.IndexOf('?');
        if (qIdx >= 0)
        {
            foreach (string part in connectUri[(qIdx + 1)..].Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = part.IndexOf('=');
                if (eq > 0 && part[..eq].Equals("npub", StringComparison.OrdinalIgnoreCase))
                {
                    string npub = Uri.UnescapeDataString(part[(eq + 1)..]);
                    target = Routers.FirstOrDefault(r => string.Equals(r.RouterNpub, npub, StringComparison.OrdinalIgnoreCase));
                    break;
                }
            }
        }
        target ??= Routers.FirstOrDefault();
        if (target is null)
        {
            LogInfo("HandleConnectUriAsync: brak sparowanych routerów.");
            StatusMessage = "Brak sparowanych routerów.";
            return;
        }

        IsBusy = true;
        StatusMessage = $"Zestawianie tunelu E2EE z {target.Name}...";
        LogInfo($"Connect start (deep-link): {target.Name} ({target.RouterNpub})");
        try
        {
            await _connectionManager.ConnectRouterAsync(target);
            target.LastConnectedAt = DateTimeOffset.UtcNow;
            await _store.UpsertRouterAsync(target);
            int latency = _connectionManager.ActiveSession?.LatencyMs ?? -1;
            LogInfo($"Connect success (deep-link): latency={latency}ms");
            StatusMessage = string.Empty;
            await Shell.Current.GoToAsync("dashboard");
            if (connectUri.Contains("luci=1", StringComparison.OrdinalIgnoreCase))
            {
                await Task.Delay(500);
                await Shell.Current.GoToAsync("luci");
            }
        }
        catch (Exception ex)
        {
            LogInfo($"Connect error (deep-link): {ex}");
            StatusMessage = $"Błąd połączenia: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    public async Task RefreshAsync()
    {
        var items = await _store.LoadRoutersAsync();
        Routers.Clear();
        foreach (var item in items)
            Routers.Add(item);
        HasRouters = Routers.Count > 0;
    }

    [RelayCommand]
    private async Task GoToPairAsync()
    {
        await Shell.Current.GoToAsync("pair");
    }

    [RelayCommand]
    private async Task GoToSettingsAsync()
    {
        await Shell.Current.GoToAsync("settings");
    }

    [RelayCommand]
    private async Task ConnectAsync(RouterProfile profile)
    {
        if (IsBusy) return;
        IsBusy = true;
        StatusMessage = $"Zestawianie tunelu E2EE z {profile.Name}...";
        LogInfo($"Connect start: {profile.Name} ({profile.RouterNpub})");
        try
        {
            await _connectionManager.ConnectRouterAsync(profile);
            profile.LastConnectedAt = DateTimeOffset.UtcNow;
            await _store.UpsertRouterAsync(profile);
            int latency = _connectionManager.ActiveSession?.LatencyMs ?? -1;
            LogInfo($"Connect success: latency={latency}ms");
            StatusMessage = string.Empty;
            await Shell.Current.GoToAsync("dashboard");
        }
        catch (Exception ex)
        {
            LogInfo($"Connect error: {ex}");
            StatusMessage = $"Błąd połączenia: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task RenameAsync(RouterProfile profile)
    {
        var page = Shell.Current?.CurrentPage;
        if (page is null) return;

        string? newName = await page.DisplayPromptAsync(
            Loc["RenameRouterTitle"],
            Loc["RenameRouterPrompt"],
            accept: Loc["SaveBtn"],
            cancel: Loc["CancelBtn"],
            initialValue: profile.Name,
            maxLength: 48);

        if (string.IsNullOrWhiteSpace(newName))
            return;

        string trimmed = newName.Trim();
        if (trimmed == profile.Name)
            return;

        profile.Name = trimmed;
        await _store.UpsertRouterAsync(profile);
        if (_connectionManager.ActiveProfile is not null &&
            string.Equals(_connectionManager.ActiveProfile.RouterPubHex, profile.RouterPubHex, StringComparison.OrdinalIgnoreCase))
        {
            _connectionManager.ActiveProfile.Name = trimmed;
        }
        await RefreshAsync();
    }

    [RelayCommand]
    private async Task RemoveAsync(RouterProfile profile)
    {
        await _store.RemoveRouterAsync(profile.Id);
        await RefreshAsync();
    }

    [RelayCommand]
    private async Task GoToInstallAsync()
    {
        await Shell.Current.GoToAsync("install");
    }
}
