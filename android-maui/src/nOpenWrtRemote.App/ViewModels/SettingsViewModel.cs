using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using nOpenWrtRemote.App.Services;

namespace nOpenWrtRemote.App.ViewModels;

public partial class SettingsViewModel : ObservableObject
{
    private readonly IdentityService _identity;
    private readonly RouterStoreService _store;
    private readonly ConnectionManager _connectionManager;
    private readonly EntitlementService _entitlement;

    public SettingsViewModel(
        IdentityService identity,
        RouterStoreService store,
        ConnectionManager connectionManager,
        LocalizationService loc,
        EntitlementService entitlement)
    {
        _identity = identity;
        _store = store;
        _connectionManager = connectionManager;
        _entitlement = entitlement;
        Loc = loc;
        _selectedLanguage = loc.AvailableLanguages.FirstOrDefault(l => l.Code == loc.CurrentLanguage)
                            ?? loc.AvailableLanguages[0];
        _customTranslationInput = loc.ExportSavedCustomOrTemplateJson();
    }

    public LocalizationService Loc { get; }

    public IReadOnlyList<LanguageOption> Languages => Loc.AvailableLanguages;

    [ObservableProperty] private string _deviceNpub = "...";
    [ObservableProperty] private string _defaultRelay = "wss://relay.gfmm.eu";
    [ObservableProperty] private bool _biometricEnabled;
    [ObservableProperty] private LanguageOption _selectedLanguage;
    [ObservableProperty] private string _customTranslationInput = string.Empty;
    [ObservableProperty] private string _infoMessage = string.Empty;

    public async Task LoadAsync()
    {
        DeviceNpub = await _identity.GetNpubAsync();
        DefaultRelay = _store.DefaultRelay;
        BiometricEnabled = _store.BiometricEnabled;
        SelectedLanguage = Loc.AvailableLanguages.FirstOrDefault(l => l.Code == Loc.CurrentLanguage)
                           ?? Loc.AvailableLanguages[0];
    }

    partial void OnBiometricEnabledChanged(bool value)
    {
        _store.BiometricEnabled = value;
    }

    partial void OnSelectedLanguageChanged(LanguageOption value)
    {
        if (value is not null && Loc.CurrentLanguage != value.Code)
        {
            Loc.CurrentLanguage = value.Code;
            InfoMessage = $"{Loc["LanguageSection"]}: {value.DisplayName}";
        }
    }

    [RelayCommand]
    private async Task CopyTranslationTemplateAsync()
    {
        string tpl = Loc.ExportTemplateJson();
        await Clipboard.Default.SetTextAsync(tpl);
        CustomTranslationInput = tpl;
        InfoMessage = "Skopiowano szablon EN do schowka.";
    }

    [RelayCommand]
    private async Task OpenGoogleTranslateAsync()
    {
        string url = Loc.BuildGoogleTranslateUrl("auto");
        await Browser.Default.OpenAsync(url, BrowserLaunchMode.SystemPreferred);
    }

    [RelayCommand]
    private void ApplyCustomTranslation()
    {
        try
        {
            int count = Loc.ImportCustomTranslation(CustomTranslationInput);
            SelectedLanguage = Loc.AvailableLanguages.First(l => l.Code == "custom");
            InfoMessage = $"Zastosowano własne tłumaczenie ({count} kluczy).";
        }
        catch (Exception ex)
        {
            InfoMessage = ex.Message;
        }
    }

    [RelayCommand]
    private async Task SaveRelayAsync()
    {
        _store.DefaultRelay = DefaultRelay;
        InfoMessage = "OK";
        await Task.CompletedTask;
    }

    [RelayCommand]
    private async Task CopyNpubAsync()
    {
        await Clipboard.Default.SetTextAsync(DeviceNpub);
        InfoMessage = "npub copied";
    }

    [RelayCommand]
    private void ClearLuciCache()
    {
        _connectionManager.ActiveProxy?.ClearCache();
        InfoMessage = "Cache cleared";
    }

    [RelayCommand]
    private async Task PurchaseRemoveAdsAsync()
    {
        InfoMessage = await _entitlement.PurchaseRemoveAdsAsync();
    }

    [RelayCommand]
    private async Task RestorePurchasesAsync()
    {
        InfoMessage = await _entitlement.RestorePurchasesAsync();
    }

    [RelayCommand]
    private async Task OpenPrivacyPolicyAsync()
    {
        await Browser.Default.OpenAsync("https://gfmm.eu/nopenwrtremote/privacy", BrowserLaunchMode.SystemPreferred);
    }
}
