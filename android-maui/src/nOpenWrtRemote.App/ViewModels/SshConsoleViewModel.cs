using System.Text;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using nOpenWrtRemote.App.Services;
using nOpenWrtRemote.Core.Network;
using Renci.SshNet;

namespace nOpenWrtRemote.App.ViewModels;

public partial class SshConsoleViewModel : ObservableObject, IAsyncDisposable
{
    private static readonly Regex AnsiRegex = new(@"\x1B\[[0-9;?]*[ -/]*[@-~]|\x1B\][^\x07]*\x07", RegexOptions.Compiled);

    private readonly ConnectionManager _connectionManager;
    private readonly RouterStoreService _store;
    private readonly StringBuilder _buffer = new();

    private LocalSshProxyServer? _sshProxy;
    private SshClient? _sshClient;
    private ShellStream? _shell;
    private CancellationTokenSource? _rxCts;

    public SshConsoleViewModel(
        ConnectionManager connectionManager,
        RouterStoreService store,
        LocalizationService loc)
    {
        _connectionManager = connectionManager;
        _store = store;
        Loc = loc;
        _statusText = loc["SshReady"];
    }

    public LocalizationService Loc { get; }

    [ObservableProperty] private string _username = "root";
    [ObservableProperty] private string _password = string.Empty;
    [ObservableProperty] private string _commandInput = string.Empty;
    [ObservableProperty] private string _terminalOutput = string.Empty;
    [ObservableProperty] private string _statusText;
    [ObservableProperty] private bool _isConnected;
    [ObservableProperty] private bool _isBusy;

    public async Task InitializeAsync()
    {
        var profile = _connectionManager.ActiveProfile;
        if (profile is null)
            return;

        Username = string.IsNullOrWhiteSpace(profile.LuciUsername) ? "root" : profile.LuciUsername;
        string? savedPwd = await _store.GetLuciPasswordAsync(profile.RouterPubHex);
        if (!string.IsNullOrEmpty(savedPwd))
        {
            Password = savedPwd;
            if (!IsConnected && !IsBusy)
                await ConnectAsync();
        }
    }

    [RelayCommand]
    public async Task ConnectAsync()
    {
        if (IsBusy || IsConnected)
            return;
        if (_connectionManager.ActiveSession is not { IsConnected: true } session)
        {
            StatusText = Loc["TunnelNoActive"];
            return;
        }

        IsBusy = true;
        StatusText = Loc["SshConnecting"];
        try
        {
            await DisconnectAsync();

            _sshProxy = new LocalSshProxyServer(session);
            _sshProxy.Start();

            string user = string.IsNullOrWhiteSpace(Username) ? "root" : Username.Trim();
            string pwd = Password ?? string.Empty;
            int port = _sshProxy.Port;

            await Task.Run(() =>
            {
                var info = new ConnectionInfo("127.0.0.1", port, user, new PasswordAuthenticationMethod(user, pwd))
                {
                    Timeout = TimeSpan.FromSeconds(15)
                };
                _sshClient = new SshClient(info);
                _sshClient.Connect();
                _shell = _sshClient.CreateShellStream("xterm", 90, 32, 800, 600, 4096);
            });

            IsConnected = true;
            StatusText = $"{Loc["SshConnected"]} ({user}@127.0.0.1:22 • E2EE)";
            _rxCts = new CancellationTokenSource();
            _ = Task.Run(() => ReadShellLoopAsync(_rxCts.Token));
        }
        catch (Exception ex)
        {
            StatusText = $"SSH error: {ex.Message}";
            await DisconnectAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ReadShellLoopAsync(CancellationToken ct)
    {
        byte[] buf = new byte[4096];
        try
        {
            while (!ct.IsCancellationRequested && _shell is not null && _sshClient is { IsConnected: true })
            {
                if (_shell.DataAvailable)
                {
                    int n = await _shell.ReadAsync(buf, ct);
                    if (n <= 0) break;
                    string chunk = Encoding.UTF8.GetString(buf, 0, n);
                    string clean = AnsiRegex.Replace(chunk, string.Empty).Replace("\r\n", "\n").Replace('\r', '\n');
                    MainThread.BeginInvokeOnMainThread(() => AppendOutput(clean));
                }
                else
                {
                    await Task.Delay(40, ct);
                }
            }
        }
        catch
        {
            // Disconnected
        }
        finally
        {
            MainThread.BeginInvokeOnMainThread(() =>
            {
                if (IsConnected)
                {
                    IsConnected = false;
                    StatusText = Loc["SshDisconnected"];
                }
            });
        }
    }

    private void AppendOutput(string text)
    {
        _buffer.Append(text);
        if (_buffer.Length > 24000)
            _buffer.Remove(0, _buffer.Length - 20000);
        TerminalOutput = _buffer.ToString();
    }

    [RelayCommand]
    private void SendCommand()
    {
        if (!IsConnected || _shell is null)
            return;
        string cmd = CommandInput;
        CommandInput = string.Empty;
        _shell.WriteLine(cmd);
        _shell.Flush();
    }

    [RelayCommand]
    private void RunQuickCommand(string cmd)
    {
        if (!IsConnected || _shell is null)
            return;
        _shell.WriteLine(cmd);
        _shell.Flush();
    }

    [RelayCommand]
    private void SendCtrlC()
    {
        if (!IsConnected || _shell is null)
            return;
        _shell.Write("\x03");
        _shell.Flush();
    }

    [RelayCommand]
    private void ClearTerminal()
    {
        _buffer.Clear();
        TerminalOutput = string.Empty;
    }

    [RelayCommand]
    public async Task DisconnectAsync()
    {
        _rxCts?.Cancel();
        _rxCts?.Dispose();
        _rxCts = null;

        try { _shell?.Dispose(); } catch { }
        _shell = null;

        try
        {
            if (_sshClient is { IsConnected: true })
                _sshClient.Disconnect();
            _sshClient?.Dispose();
        }
        catch { }
        _sshClient = null;

        if (_sshProxy is not null)
        {
            await _sshProxy.DisposeAsync();
            _sshProxy = null;
        }
        IsConnected = false;
    }

    public async ValueTask DisposeAsync() => await DisconnectAsync();
}
