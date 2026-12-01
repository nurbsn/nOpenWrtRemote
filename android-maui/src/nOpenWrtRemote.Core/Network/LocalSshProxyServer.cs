using System.Net;
using System.Net.Sockets;

namespace nOpenWrtRemote.Core.Network;

/// <summary>
/// Loopback-only (127.0.0.1) TCP proxy that forwards an SSH client connection through the E2EE NORT-1 tunnel
/// to the router's 127.0.0.1:22 Dropbear SSH service.
/// </summary>
public sealed class LocalSshProxyServer : IAsyncDisposable
{
    private readonly TunnelSession _session;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private Task? _acceptLoop;

    public LocalSshProxyServer(TunnelSession session)
    {
        _session = session;
        _listener = new TcpListener(IPAddress.Loopback, 0);
    }

    public int Port { get; private set; }

    public void Start()
    {
        if (_acceptLoop is not null)
            return;

        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(ct);
            }
            catch
            {
                break;
            }
            _ = Task.Run(() => HandleClientAsync(client, ct), ct);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        uint? streamId = null;
        try
        {
            using (client)
            using (var netStream = client.GetStream())
            {
                var (sid, reader) = await _session.OpenTcpStreamAsync(ct);
                streamId = sid;

                using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                CancellationToken linkCt = linkedCts.Token;

                var txTask = Task.Run(async () =>
                {
                    byte[] buf = new byte[16 * 1024];
                    try
                    {
                        while (!linkCt.IsCancellationRequested)
                        {
                            int n = await netStream.ReadAsync(buf, linkCt);
                            if (n <= 0) break;
                            await _session.SendTcpDataAsync(sid, buf.AsMemory(0, n), linkCt);
                        }
                    }
                    catch
                    {
                        // Socket or tunnel closed
                    }
                    finally
                    {
                        linkedCts.Cancel();
                    }
                }, linkCt);

                var rxTask = Task.Run(async () =>
                {
                    try
                    {
                        await foreach (byte[] chunk in reader.ReadAllAsync(linkCt))
                        {
                            if (chunk.Length > 0)
                            {
                                await netStream.WriteAsync(chunk, linkCt);
                                await netStream.FlushAsync(linkCt);
                            }
                        }
                    }
                    catch
                    {
                        // Socket or tunnel closed
                    }
                    finally
                    {
                        linkedCts.Cancel();
                    }
                }, linkCt);

                await Task.WhenAny(txTask, rxTask);
                linkedCts.Cancel();
                try { await Task.WhenAll(txTask, rxTask); } catch { }
            }
        }
        catch
        {
            // Ignore failed tunnel open or abrupt disconnect
        }
        finally
        {
            if (streamId.HasValue)
                await _session.CloseTcpStreamAsync(streamId.Value);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        if (_acceptLoop is not null)
        {
            try { await _acceptLoop; } catch { }
        }
        _cts.Dispose();
    }
}
