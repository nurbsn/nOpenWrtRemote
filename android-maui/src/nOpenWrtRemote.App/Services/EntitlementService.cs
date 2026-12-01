using System.ComponentModel;

namespace nOpenWrtRemote.App.Services;

/// <summary>
/// Manages AdMob configuration placeholders, GDPR/UMP consent readiness, and "Remove Ads" (Premium) entitlement.
/// </summary>
public sealed class EntitlementService : INotifyPropertyChanged
{
    private const string AdsRemovedPrefKey = "nort_premium_remove_ads_v1";

    // Fill these with your real AdMob IDs and Play Billing SKU before publishing an ad-supported Play Store release.
    public const string RemoveAdsProductId = "remove_ads_lifetime";
    public const string AndroidAdMobAppId = "";
    public const string AndroidBannerUnitId = "";

    private bool _isAdsRemoved;

    public event PropertyChangedEventHandler? PropertyChanged;

    public EntitlementService()
    {
        _isAdsRemoved = Preferences.Default.Get(AdsRemovedPrefKey, false);
    }

    public bool IsAdsRemoved
    {
        get => _isAdsRemoved;
        private set
        {
            if (_isAdsRemoved == value)
                return;
            _isAdsRemoved = value;
            Preferences.Default.Set(AdsRemovedPrefKey, value);
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsAdsRemoved)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(ShouldShowAds)));
        }
    }

    public bool IsAdMobConfigured =>
        !string.IsNullOrWhiteSpace(AndroidAdMobAppId) &&
        !string.IsNullOrWhiteSpace(AndroidBannerUnitId);

    public bool ShouldShowAds => !IsAdsRemoved && IsAdMobConfigured;

    public Task<string> PurchaseRemoveAdsAsync()
    {
        // Hook Plugin.InAppBilling here once Play Console product 'remove_ads_lifetime' is created.
        return Task.FromResult("Play Billing SKU 'remove_ads_lifetime' gotowy do podpięcia w Play Console.");
    }

    public Task<string> RestorePurchasesAsync()
    {
        // Hook Plugin.InAppBilling GetPurchasesAsync() here.
        return Task.FromResult(IsAdsRemoved
            ? "Premium aktywne (reklamy wyłączone)."
            : "Brak aktywnego zakupu Premium w pamięci lokalnej.");
    }
}
