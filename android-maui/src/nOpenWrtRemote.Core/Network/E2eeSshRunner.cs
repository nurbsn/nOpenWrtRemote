using Renci.SshNet;

namespace nOpenWrtRemote.Core.Network;

public static class E2eeSshRunner
{
    public static async Task<(int ExitCode, string Output)> RunCommandAsync(
        TunnelSession session,
        string username,
        string password,
        string command,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        if (string.IsNullOrWhiteSpace(command))
            throw new ArgumentException("Command cannot be empty.", nameof(command));

        await using var proxy = new LocalSshProxyServer(session);
        proxy.Start();

        return await Task.Run(() =>
        {
            using var client = new SshClient("127.0.0.1", proxy.Port, username, password);
            client.ConnectionInfo.Timeout = TimeSpan.FromSeconds(12);
            client.Connect();
            try
            {
                using var cmd = client.CreateCommand(command);
                cmd.CommandTimeout = TimeSpan.FromSeconds(25);
                string stdout = cmd.Execute();
                string stderr = cmd.Error;
                string combined = string.IsNullOrWhiteSpace(stderr)
                    ? stdout.Trim()
                    : $"{stdout.Trim()}\n{stderr.Trim()}".Trim();
                return (cmd.ExitStatus ?? 0, combined);
            }
            finally
            {
                if (client.IsConnected)
                    client.Disconnect();
            }
        }, ct);
    }
}
