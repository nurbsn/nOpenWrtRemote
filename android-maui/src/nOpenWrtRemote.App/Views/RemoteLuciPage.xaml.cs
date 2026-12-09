using nOpenWrtRemote.App.ViewModels;

namespace nOpenWrtRemote.App.Views;

public partial class RemoteLuciPage : ContentPage
{
    private readonly RemoteLuciViewModel _vm;

    public RemoteLuciPage(RemoteLuciViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        BindingContext = vm;
        _vm.TunnelReconnected += () =>
        {
            MainThread.BeginInvokeOnMainThread(() =>
            {
                LuciWebView.Source = _vm.EntryUrl;
            });
        };
        LuciWebView.HandlerChanged += OnWebViewHandlerChanged;
        LuciWebView.Navigated += async (_, e) =>
        {
#if ANDROID
            Android.Util.Log.Info("NORT", $"WebView Navigated: result={e.Result} url={e.Url}");
#endif
            if (e.Result == WebNavigationResult.Success &&
                !string.IsNullOrEmpty(e.Url) &&
                e.Url.Contains("/cgi-bin/luci", StringComparison.OrdinalIgnoreCase))
            {
                await TryAutofillLuciLoginAsync();
            }
        };
    }

    private async Task TryAutofillLuciLoginAsync()
    {
        try
        {
            var (user, pwd) = await _vm.GetSavedCredentialsAsync();
            if (string.IsNullOrEmpty(pwd))
                return;

            string userJson = System.Text.Json.JsonSerializer.Serialize(user);
            string pwdJson = System.Text.Json.JsonSerializer.Serialize(pwd);
            string js = $$"""
                (function() {
                    var u = document.querySelector('input[name="luci_username"]');
                    var p = document.querySelector('input[name="luci_password"]');
                    if (u && p && !p.value) {
                        u.value = {{userJson}};
                        p.value = {{pwdJson}};
                    }
                })();
                """;
            await LuciWebView.EvaluateJavaScriptAsync(js);
        }
        catch
        {
            // Ignore transient WebView JS evaluation errors
        }
    }

    private void OnWebViewHandlerChanged(object? sender, EventArgs e)
    {
#if ANDROID
        if (LuciWebView.Handler?.PlatformView is Android.Webkit.WebView androidWebView)
        {
            androidWebView.Settings.JavaScriptEnabled = true;
            androidWebView.Settings.DomStorageEnabled = true;
            androidWebView.Settings.DatabaseEnabled = true;
            androidWebView.Settings.LoadWithOverviewMode = true;
            androidWebView.Settings.UseWideViewPort = true;
            Android.Webkit.CookieManager.Instance?.SetAcceptCookie(true);
            Android.Webkit.CookieManager.Instance?.SetAcceptThirdPartyCookies(androidWebView, true);
        }
#endif
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        _vm.RefreshState();
#if ANDROID
        Android.Util.Log.Info("NORT", $"RemoteLuciPage OnAppearing: badge={_vm.TunnelBadge} entry={_vm.EntryUrl}");
#endif
        LuciWebView.Source = _vm.EntryUrl;
    }

    private void OnReloadClicked(object? sender, EventArgs e)
    {
        _vm.RefreshState();
        LuciWebView.Reload();
    }

    private void OnWebViewNavigating(object? sender, WebNavigatingEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(e.Url) || e.Url == "about:blank")
            return;

        // Strictly block navigation outside our local 127.0.0.1 loopback proxy port
        if (!e.Url.StartsWith(_vm.AllowedBaseUrl, StringComparison.OrdinalIgnoreCase))
        {
            e.Cancel = true;
        }
    }
}
