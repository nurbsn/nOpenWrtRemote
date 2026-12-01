using nOpenWrtRemote.App.Services;

namespace nOpenWrtRemote.App.Views;

public partial class AdBannerView : ContentView
{
    private EntitlementService? _entitlement;

    public AdBannerView()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private void OnLoaded(object? sender, EventArgs e)
    {
        _entitlement ??= Application.Current?.Handler?.MauiContext?.Services.GetService<EntitlementService>();
        if (_entitlement is null)
            return;

        _entitlement.PropertyChanged += OnEntitlementChanged;
        UpdateVisibility();
    }

    private void OnUnloaded(object? sender, EventArgs e)
    {
        if (_entitlement is not null)
            _entitlement.PropertyChanged -= OnEntitlementChanged;
    }

    private void OnEntitlementChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        MainThread.BeginInvokeOnMainThread(UpdateVisibility);
    }

    private void UpdateVisibility()
    {
        if (_entitlement is null)
        {
            IsVisible = false;
            return;
        }
        IsVisible = _entitlement.ShouldShowAds;
    }
}
