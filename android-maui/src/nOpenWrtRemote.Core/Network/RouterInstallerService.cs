using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Renci.SshNet;

namespace nOpenWrtRemote.Core.Network;

public sealed record RouterInstallResult(
    string Target,
    string Arch,
    string PackageManager,
    string PairUri);

/// <summary>
/// Installs nopenwrtremote + luci-app-nopenwrtremote onto a local OpenWrt router over LAN SSH
/// (supporting both opkg on OpenWrt 24.10 and apk/data.tar.gz extraction on OpenWrt 25.12+).
/// </summary>
public static class RouterInstallerService
{
    public const string DefaultReleaseBaseUrl = "https://github.com/nurbsn/nOpenWrtRemote/releases/latest/download";

    public static async Task<RouterInstallResult> InstallOverLanSshAsync(
        string host,
        int port,
        string username,
        string password,
        string? customPackageUrl = null,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(host))
            throw new ArgumentException("Router IP/host is required.", nameof(host));

        return await Task.Run(async () =>
        {
            var connInfo = new ConnectionInfo(
                host.Trim(),
                port,
                string.IsNullOrWhiteSpace(username) ? "root" : username.Trim(),
                new PasswordAuthenticationMethod(
                    string.IsNullOrWhiteSpace(username) ? "root" : username.Trim(),
                    password ?? string.Empty))
            {
                Timeout = TimeSpan.FromSeconds(12)
            };

            using var ssh = new SshClient(connInfo);
            progress?.Report($"SSH -> {host}:{port}...");
            ssh.Connect();
            ct.ThrowIfCancellationRequested();

            string probe = RunCmd(ssh, "cat /etc/openwrt_release 2>/dev/null; echo \"UNAME_M=$(uname -m)\"; echo \"HAS_OPKG=$(command -v opkg || true)\"; echo \"HAS_APK=$(command -v apk || true)\"");
            string target = ParseReleaseField(probe, "DISTRIB_TARGET");
            string arch = ParseReleaseField(probe, "DISTRIB_ARCH");
            string unameM = ParseReleaseField(probe, "UNAME_M");
            bool hasApk = probe.Contains("HAS_APK=/", StringComparison.Ordinal);
            bool hasOpkg = probe.Contains("HAS_OPKG=/", StringComparison.Ordinal);
            string pkgMgr = hasApk ? "apk" : (hasOpkg ? "opkg" : "unknown");

            progress?.Report($"Wykryto: target={target}, arch={arch} ({unameM}), pkg={pkgMgr}");

            string sdkSlug = MapToSdkSlug(target, arch, unameM);
            string downloadUrl = string.IsNullOrWhiteSpace(customPackageUrl)
                ? $"{DefaultReleaseBaseUrl}/openwrt-ipk-{sdkSlug}.zip"
                : customPackageUrl.Trim();

            progress?.Report($"Pobieranie paczek: {downloadUrl}");
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(45) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("nOpenWrtRemote-Installer/1.0");
            byte[] downloaded = await http.GetByteArrayAsync(downloadUrl, ct);

            var ipkFiles = ExtractIpks(downloaded, downloadUrl);
            if (ipkFiles.Count == 0)
                throw new InvalidOperationException("Pobrane archiwum nie zawiera plików .ipk.");

            if (hasOpkg && !hasApk)
            {
                progress?.Report("Instalacja zależności (opkg update)...");
                RunCmd(ssh, "opkg update && opkg install libmbedtls libjson-c ca-bundle || true");
                foreach (var (name, bytes) in ipkFiles)
                {
                    progress?.Report($"Wysyłanie i instalacja {name}...");
                    UploadBytes(ssh, bytes, $"/tmp/{name}");
                    string inst = RunCmd(ssh, $"opkg install --force-reinstall /tmp/{name}");
                    progress?.Report(inst.Trim());
                }
                RunCmd(ssh, "rm -f /tmp/*nopenwrtremote*.ipk");
            }
            else
            {
                // OpenWrt 25.12+ (apk) or fallback: install deps via apk if present, then extract data.tar.gz from each .ipk into /
                if (hasApk)
                {
                    progress?.Report("Instalacja zależności (apk)...");
                    RunCmd(ssh, "apk update && apk add libmbedtls libjson-c ca-bundle || true");
                }
                foreach (var (name, bytes) in ipkFiles)
                {
                    progress?.Report($"Rozpakowywanie {name} (data.tar.gz -> /)...");
                    byte[] dataTarGz = ExtractDataTarGzFromIpk(bytes);
                    UploadBytes(ssh, dataTarGz, "/tmp/nort_data.tar.gz");
                    RunCmd(ssh, "tar -xzf /tmp/nort_data.tar.gz -C / && rm -f /tmp/nort_data.tar.gz");
                }
                RunCmd(ssh, "chmod 755 /usr/bin/nopenwrtremote-agent /etc/init.d/nopenwrtremote /usr/libexec/rpcd/luci.nopenwrtremote 2>/dev/null || true");
            }

            progress?.Report("Konfiguracja i uruchamianie usługi nopenwrtremote...");
            RunCmd(ssh, "/etc/init.d/nopenwrtremote enable && /etc/init.d/nopenwrtremote restart && /etc/init.d/rpcd restart");

            // Give agent & rpcd a moment to register ubus object
            string pairUri = string.Empty;
            for (int attempt = 0; attempt < 6; attempt++)
            {
                await Task.Delay(1000, ct);
                string ubusOut = RunCmd(ssh, "ubus call luci.nopenwrtremote start_pairing 2>/dev/null || true").Trim();
                if (ubusOut.StartsWith('{'))
                {
                    using var doc = JsonDocument.Parse(ubusOut);
                    if (doc.RootElement.TryGetProperty("pair_uri", out var pu))
                    {
                        pairUri = pu.GetString() ?? string.Empty;
                        if (!string.IsNullOrWhiteSpace(pairUri))
                            break;
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(pairUri))
                throw new InvalidOperationException("Zainstalowano pakiet, ale nie udało się pobrać pair_uri z ubus.");

            progress?.Report("Instalacja zakończona. Uzyskano URI parowania.");
            return new RouterInstallResult(target, arch, pkgMgr, pairUri);
        }, ct);
    }

    private static string RunCmd(SshClient ssh, string command)
    {
        using var cmd = ssh.CreateCommand(command);
        cmd.CommandTimeout = TimeSpan.FromSeconds(60);
        string result = cmd.Execute();
        if (cmd.ExitStatus != 0 && !string.IsNullOrWhiteSpace(cmd.Error))
            return result + "\n" + cmd.Error;
        return result;
    }

    private static void UploadBytes(SshClient ssh, byte[] data, string remotePath)
    {
        string b64 = Convert.ToBase64String(data);
        RunCmd(ssh, $": > '{remotePath}.b64'");
        const int chunk = 4096;
        for (int i = 0; i < b64.Length; i += chunk)
        {
            string part = b64.Substring(i, Math.Min(chunk, b64.Length - i));
            RunCmd(ssh, $"printf '%s' '{part}' >> '{remotePath}.b64'");
        }
        using var dec = ssh.CreateCommand($"base64 -d '{remotePath}.b64' > '{remotePath}' && rm -f '{remotePath}.b64'");
        dec.CommandTimeout = TimeSpan.FromSeconds(30);
        dec.Execute();
        if (dec.ExitStatus != 0)
            throw new IOException($"Upload to {remotePath} failed: {dec.Error}");
    }

    private static List<(string Name, byte[] Bytes)> ExtractIpks(byte[] payload, string url)
    {
        var list = new List<(string, byte[])>();
        if (payload.Length >= 2 && payload[0] == 0x50 && payload[1] == 0x4B) // ZIP magic PK
        {
            using var ms = new MemoryStream(payload);
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
            foreach (var entry in zip.Entries.Where(e => e.Name.EndsWith(".ipk", StringComparison.OrdinalIgnoreCase))
                         .OrderBy(e => e.Name.StartsWith("luci-app-", StringComparison.OrdinalIgnoreCase) ? 1 : 0))
            {
                using var es = entry.Open();
                using var outMs = new MemoryStream();
                es.CopyTo(outMs);
                list.Add((entry.Name, outMs.ToArray()));
            }
        }
        else
        {
            string name = Path.GetFileName(new Uri(url).AbsolutePath);
            if (string.IsNullOrWhiteSpace(name)) name = "package.ipk";
            list.Add((name, payload));
        }
        return list;
    }

    private static byte[] ExtractDataTarGzFromIpk(byte[] ipkBytes)
    {
        using var ipkMs = new MemoryStream(ipkBytes);
        using var gz = new GZipStream(ipkMs, CompressionMode.Decompress);
        using var tar = new TarReader(gz);
        TarEntry? entry;
        while ((entry = tar.GetNextEntry()) is not null)
        {
            if (entry.Name.EndsWith("data.tar.gz", StringComparison.OrdinalIgnoreCase) && entry.DataStream is not null)
            {
                using var outMs = new MemoryStream();
                entry.DataStream.CopyTo(outMs);
                return outMs.ToArray();
            }
        }
        throw new InvalidDataException("Nie znaleziono data.tar.gz wewnątrz paczki .ipk.");
    }

    private static string ParseReleaseField(string text, string key)
    {
        foreach (string line in text.Split('\n'))
        {
            string trimmed = line.Trim();
            if (trimmed.StartsWith(key + "=", StringComparison.Ordinal))
                return trimmed[(key.Length + 1)..].Trim('\'', '"', ' ', '\r');
        }
        return string.Empty;
    }

    public static string MapToSdkSlug(string distribTarget, string distribArch, string unameM)
    {
        if (distribTarget.StartsWith("mediatek/filogic", StringComparison.OrdinalIgnoreCase) ||
            distribArch.Equals("aarch64_cortex-a53", StringComparison.OrdinalIgnoreCase))
            return "mediatek-filogic-24.10.8";
        if (distribTarget.StartsWith("ramips/mt7621", StringComparison.OrdinalIgnoreCase) ||
            distribArch.Equals("mipsel_24kc", StringComparison.OrdinalIgnoreCase))
            return "ramips-mt7621-24.10.8";
        if (distribTarget.StartsWith("ath79", StringComparison.OrdinalIgnoreCase) ||
            distribArch.Equals("mips_24kc", StringComparison.OrdinalIgnoreCase))
            return "ath79-generic-24.10.8";
        if (distribTarget.StartsWith("ipq40xx", StringComparison.OrdinalIgnoreCase) ||
            distribArch.StartsWith("arm_cortex-a7", StringComparison.OrdinalIgnoreCase))
            return "ipq40xx-generic-24.10.8";
        if (distribTarget.StartsWith("x86/64", StringComparison.OrdinalIgnoreCase) ||
            distribArch.Equals("x86_64", StringComparison.OrdinalIgnoreCase) ||
            unameM.Equals("x86_64", StringComparison.OrdinalIgnoreCase))
            return "x86-64-24.10.8";

        return "mediatek-filogic-24.10.8";
    }
}
