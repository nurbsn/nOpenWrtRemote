using System.Text.Json;
using nOpenWrtRemote.Core.Models;
using nOpenWrtRemote.Core.Protocol;

namespace nOpenWrtRemote.App.Services;

public sealed class RouterStoreService
{
    private const string RoutersKey = "nort_routers_json_v1";
    private const string MacrosKey = "nort_macros_json_v1";
    private const string BiometricKey = "nort_biometric_enabled";
    private const string DefaultRelayKey = "nort_default_relay";

    public async Task<List<RouterProfile>> LoadRoutersAsync()
    {
        string? json = await SecureStorage.Default.GetAsync(RoutersKey);
        if (string.IsNullOrWhiteSpace(json))
            return [];
        return JsonSerializer.Deserialize<List<RouterProfile>>(json) ?? [];
    }

    public async Task SaveRoutersAsync(List<RouterProfile> routers)
    {
        string json = JsonSerializer.Serialize(routers);
        await SecureStorage.Default.SetAsync(RoutersKey, json);
    }

    public async Task UpsertRouterAsync(RouterProfile profile)
    {
        var list = await LoadRoutersAsync();
        int idx = list.FindIndex(r => string.Equals(r.RouterPubHex, profile.RouterPubHex, StringComparison.OrdinalIgnoreCase));
        if (idx >= 0)
            list[idx] = profile;
        else
            list.Add(profile);
        await SaveRoutersAsync(list);
    }

    public async Task RemoveRouterAsync(string routerId)
    {
        var list = await LoadRoutersAsync();
        var removed = list.Where(r => r.Id == routerId).ToList();
        list.RemoveAll(r => r.Id == routerId);
        await SaveRoutersAsync(list);
        foreach (var r in removed)
        {
            if (!string.IsNullOrWhiteSpace(r.RouterPubHex))
                SecureStorage.Default.Remove(GetPwdKey(r.RouterPubHex));
        }
    }

    public async Task<string?> GetLuciPasswordAsync(string routerPubHex)
    {
        if (string.IsNullOrWhiteSpace(routerPubHex))
            return null;
        return await SecureStorage.Default.GetAsync(GetPwdKey(routerPubHex));
    }

    public async Task SetLuciPasswordAsync(string routerPubHex, string? password)
    {
        if (string.IsNullOrWhiteSpace(routerPubHex))
            return;
        string key = GetPwdKey(routerPubHex);
        if (string.IsNullOrEmpty(password))
            SecureStorage.Default.Remove(key);
        else
            await SecureStorage.Default.SetAsync(key, password);
    }

    private static string GetPwdKey(string routerPubHex) =>
        $"nort_luci_pwd_{routerPubHex.Trim().ToLowerInvariant()}";

    public bool BiometricEnabled
    {
        get => Preferences.Default.Get(BiometricKey, false);
        set => Preferences.Default.Set(BiometricKey, value);
    }

    public string DefaultRelay
    {
        get => Preferences.Default.Get(DefaultRelayKey, NortConstants.DefaultRelay);
        set => Preferences.Default.Set(DefaultRelayKey, string.IsNullOrWhiteSpace(value) ? NortConstants.DefaultRelay : value.Trim());
    }

    public List<MacroItem> LoadMacros()
    {
        string? json = Preferences.Default.Get<string?>(MacrosKey, null);
        if (!string.IsNullOrWhiteSpace(json))
        {
            try
            {
                var list = JsonSerializer.Deserialize<List<MacroItem>>(json);
                if (list is not null)
                    return list;
            }
            catch
            {
                // Fall back to defaults if corrupted
            }
        }

        var defaults = CreateDefaultMacros();
        SaveMacros(defaults);
        return defaults;
    }

    public void SaveMacros(List<MacroItem> macros)
    {
        Preferences.Default.Set(MacrosKey, JsonSerializer.Serialize(macros));
    }

    public void UpsertMacro(MacroItem macro)
    {
        var list = LoadMacros();
        int idx = list.FindIndex(m => m.Id == macro.Id);
        if (idx >= 0)
            list[idx] = macro;
        else
            list.Add(macro);
        SaveMacros(list);
    }

    public void RemoveMacro(string macroId)
    {
        var list = LoadMacros();
        list.RemoveAll(m => m.Id == macroId);
        SaveMacros(list);
    }

    private static List<MacroItem> CreateDefaultMacros() =>
    [
        new MacroItem
        {
            Id = "wifi-toggle",
            Name = "Wi-Fi Wł. / Wył.",
            ExecuteScript =
                "if uci -q get wireless.@wifi-device[0].disabled | grep -q '^1$'; then " +
                "for s in $(uci show wireless | sed -n 's/^\\(wireless\\.[^.=]*\\)=wifi-device$/\\1/p'); do uci set \"$s.disabled=0\"; done; " +
                "uci commit wireless; wifi reload; echo 'ON|Włączone'; " +
                "else " +
                "for s in $(uci show wireless | sed -n 's/^\\(wireless\\.[^.=]*\\)=wifi-device$/\\1/p'); do uci set \"$s.disabled=1\"; done; " +
                "uci commit wireless; wifi reload; echo 'OFF|Wyłączone'; fi",
            StatusScript =
                "if uci -q get wireless.@wifi-device[0].disabled | grep -q '^1$'; then echo 'OFF|Wył.'; " +
                "else n=$(iwinfo 2>/dev/null | grep -c 'ESSID:' || echo 0); echo \"ON|$n radia\"; fi"
        },
        new MacroItem
        {
            Id = "dhcp-leases",
            Name = "Klienci DHCP",
            ExecuteScript = "cat /tmp/dhcp.leases 2>/dev/null | awk '{print $3, $4, $2}'",
            StatusScript = "c=$(wc -l < /tmp/dhcp.leases 2>/dev/null || echo 0); echo \"OK|$c\""
        },
        new MacroItem
        {
            Id = "ping-cf",
            Name = "Ping 1.1.1.1",
            ExecuteScript = "ping -c 3 -W 2 1.1.1.1",
            StatusScript = "ms=$(ping -c 1 -W 2 1.1.1.1 2>/dev/null | sed -n 's/.*time=\\([0-9.]*\\).*/\\1/p'); [ -n \"$ms\" ] && echo \"ON|${ms} ms\" || echo 'OFF|Brak'"
        },
        new MacroItem
        {
            Id = "restart-net",
            Name = "Restart Sieci",
            ExecuteScript = "/etc/init.d/network restart && echo 'Network restarted'",
            StatusScript = "ubus call network.interface.wan status 2>/dev/null | grep -q '\"up\": true' && echo 'ON|WAN UP' || echo 'OFF|WAN DOWN'",
            RequireConfirmation = true
        },
        new MacroItem
        {
            Id = "restart-fw",
            Name = "Restart Zapory",
            ExecuteScript = "/etc/init.d/firewall restart && echo 'Firewall restarted'",
            StatusScript = "/etc/init.d/firewall status 2>/dev/null | grep -qi 'running\\|active' && echo 'ON|OK' || echo 'WARN|Sprawdź'"
        },
        new MacroItem
        {
            Id = "reboot-router",
            Name = "Restart Routera",
            ExecuteScript = "reboot && echo 'Rebooting...'",
            StatusScript = "up=$(awk '{printf \"%dd %dh\", $1/86400, ($1%86400)/3600}' /proc/uptime); echo \"OK|$up\"",
            RequireConfirmation = true
        }
    ];
}
