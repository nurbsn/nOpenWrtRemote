using System.Net;
using nOpenWrtRemote.Core.Crypto;
using nOpenWrtRemote.Core.Network;
using nOpenWrtRemote.Core.Protocol;
using Xunit;

namespace nOpenWrtRemote.Core.Tests;

public sealed class LiveWranglerTests
{
    [Fact]
    public async Task Live_Wrangler_Workerd_And_MockRouter_EndToEnd()
    {
        string? rawUri = Environment.GetEnvironmentVariable("NORT_LIVE_PAIR_URI");
        if (string.IsNullOrWhiteSpace(rawUri))
        {
            // Opt-in only when running against a live wrangler dev + MockRouter instance
            return;
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var pairing = PairingUri.Parse(rawUri);
        var (clientPriv, _) = NostrCrypto.GenerateKeyPair();

        // 1. Pair over real Cloudflare NostrRelayDO (BIP-340 Schnorr verified by @noble/curves)
        var profile = await TunnelSession.PairAsync(clientPriv, pairing, "LocalLiveTest", cts.Token);
        Assert.Equal("Mock-OpenWrt-AX6000", profile.Name);

        // 2. Open E2EE PFS tunnel over real Cloudflare TunnelRoomDO (SHA-256 peer_hash auth)
        await using var session = await TunnelSession.ConnectAsync(clientPriv, profile, cts.Token);
        Assert.True(session.IsConnected);

        // 3. Query /ubus JSON-RPC telemetry over real E2EE tunnel
        var telemetry = await UbusClient.FetchTelemetryAsync(session, ct: cts.Token);
        Assert.Equal("Mock-OpenWrt-AX6000", telemetry.Hostname);
        Assert.True(telemetry.WanUp);
        Assert.Equal(2, telemetry.ConnectedDevicesCount);

        // 4. LocalLuciProxyServer loopback auth + LuCI HTML + /luci-static cache
        await using var proxy = new LocalLuciProxyServer(session);
        proxy.Start();

        using var unauthHttp = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false });
        var unauthRes = await unauthHttp.GetAsync($"{proxy.BaseUrl}/cgi-bin/luci", cts.Token);
        Assert.Equal(HttpStatusCode.Forbidden, unauthRes.StatusCode);

        var cookieContainer = new CookieContainer();
        using var authedHttp = new HttpClient(new HttpClientHandler
        {
            CookieContainer = cookieContainer,
            AllowAutoRedirect = true
        });
        var luciRes = await authedHttp.GetAsync(proxy.EntryUrl, cts.Token);
        Assert.Equal(HttpStatusCode.OK, luciRes.StatusCode);
        string html = await luciRes.Content.ReadAsStringAsync(cts.Token);
        Assert.Contains("OpenWrt LuCI Mock", html);

        string js1 = await authedHttp.GetStringAsync($"{proxy.BaseUrl}/luci-static/resources/luci.js", cts.Token);
        string js2 = await authedHttp.GetStringAsync($"{proxy.BaseUrl}/luci-static/resources/luci.js", cts.Token);
        Assert.Equal(js1, js2);
        Assert.Equal(1, proxy.CacheMisses);
        Assert.Equal(1, proxy.CacheHits);
    }
}
