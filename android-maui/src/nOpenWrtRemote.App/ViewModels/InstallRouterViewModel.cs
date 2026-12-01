using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using nOpenWrtRemote.App.Services;
using nOpenWrtRemote.Core.Network;
using nOpenWrtRemote.Core.Protocol;

namespace nOpenWrtRemote.App.ViewModels;

public partial class InstallRouterViewModel : ObservableObject
{
    private readonly IdentityService _identity;
    private readonly RouterStoreService _store;
    private readonly StringBuilder _log = new();

    public InstallRouterViewModel(
        IdentityService identity,
        RouterStoreService store,
        LocalizationService loc)
    {
        _identity = identity;
        _store = store;
        Loc = loc;
    }

    public LocalizationService Loc { get; }

    [ObservableProperty] private string _routerIp = "192.168.1.1";
    [ObservableProperty] private string _sshPort = "22";
    [ObservableProperty] private string _sshUsername = "root";
    [ObservableProperty] private string _sshPassword = string.Empty;
    [ObservableProperty] private string _customUrl = string.Empty;
    [ObservableProperty] private string _installLog = string.Empty;
    [ObservableProperty] private bool _isBusy;

    [RelayCommand]
    private async Task InstallAndPairAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        _log.Clear();
        InstallLog = string.Empty;

        try
        {
            int port = int.TryParse(SshPort, out int p) && p > 0 ? p : 22;
            var progress = new Progress<string>(line =>
            {
                MainThread.BeginInvokeOnMainThread(() =>
                {
                    _log.AppendLine(line);
                    InstallLog = _log.ToString();
                });
            });

            var res = await RouterInstallerService.InstallOverLanSshAsync(
                RouterIp,
                port,
                SshUsername,
                SshPassword,
                CustomUrl,
                progress);

            var pairing = PairingUri.Parse(res.PairUri);
            byte[] privKey = await _identity.GetOrCreatePrivateKeyAsync();
            var profile = await TunnelSession.PairAsync(privKey, pairing, DeviceInfo.Current.Name);
            profile.LuciUsername = string.IsNullOrWhiteSpace(SshUsername) ? "root" : SshUsername.Trim();
            await _store.UpsertRouterAsync(profile);
            if (!string.IsNullOrEmpty(SshPassword))
                await _store.SetLuciPasswordAsync(profile.RouterPubHex, SshPassword);

            _log.AppendLine($"Sparowano pomyślnie: {profile.Name} ({profile.RouterNpub})");
            InstallLog = _log.ToString();
            await Task.Delay(700);
            await Shell.Current.GoToAsync("..");
        }
        catch (Exception ex)
        {
            _log.AppendLine($"BŁĄD: {ex.Message}");
            InstallLog = _log.ToString();
        }
        finally
        {
            IsBusy = false;
        }
    }
}
