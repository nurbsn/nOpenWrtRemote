using System.ComponentModel;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace nOpenWrtRemote.App.Services;

public sealed record LanguageOption(string Code, string DisplayName)
{
    public override string ToString() => DisplayName;
}

public sealed class LocalizationService : INotifyPropertyChanged
{
    private const string LangPrefKey = "nort_app_language_v1";
    private const string CustomJsonPrefKey = "nort_custom_translation_json_v1";

    private static readonly JsonSerializerOptions PrettyJsonOpts = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private Dictionary<string, string> _customStrings = new(StringComparer.Ordinal);
    private string _currentLanguage;

    public event PropertyChangedEventHandler? PropertyChanged;

    public IReadOnlyList<LanguageOption> AvailableLanguages { get; } =
    [
        new("pl", "Polski (PL)"),
        new("en", "English (EN)"),
        new("de", "Deutsch (DE)"),
        new("fr", "Français (FR)"),
        new("es", "Español (ES)"),
        new("uk", "Українська (UK)"),
        new("custom", "Własne / Custom (JSON)")
    ];

    public LocalizationService()
    {
        string? savedCustom = Preferences.Default.Get<string?>(CustomJsonPrefKey, null);
        if (!string.IsNullOrWhiteSpace(savedCustom))
        {
            TryParseDictionary(savedCustom, out _customStrings);
        }

        string savedLang = Preferences.Default.Get(LangPrefKey, "pl");
        _currentLanguage = IsKnownLanguage(savedLang) ? savedLang : "pl";
    }

    public string CurrentLanguage
    {
        get => _currentLanguage;
        set
        {
            string normalized = IsKnownLanguage(value) ? value : "en";
            if (_currentLanguage == normalized)
                return;
            _currentLanguage = normalized;
            Preferences.Default.Set(LangPrefKey, normalized);
            NotifyLanguageChanged();
        }
    }

    public string this[string key] => Get(key);

    public string Get(string key)
    {
        if (_currentLanguage == "custom" &&
            _customStrings.TryGetValue(key, out string? customVal) &&
            !string.IsNullOrWhiteSpace(customVal))
        {
            return customVal;
        }

        if (Translations.TryGetValue(_currentLanguage, out var dict) &&
            dict.TryGetValue(key, out string? val))
        {
            return val;
        }

        if (Translations["en"].TryGetValue(key, out string? enVal))
            return enVal;

        return key;
    }

    public string Format(string key, params object[] args)
    {
        string fmt = Get(key);
        try
        {
            return string.Format(fmt, args);
        }
        catch (FormatException)
        {
            return fmt;
        }
    }

    public string ExportTemplateJson() =>
        JsonSerializer.Serialize(Translations["en"], PrettyJsonOpts);

    public string ExportSavedCustomOrTemplateJson() =>
        _customStrings.Count > 0
            ? JsonSerializer.Serialize(_customStrings, PrettyJsonOpts)
            : ExportTemplateJson();

    public string BuildGoogleTranslateUrl(string targetLang = "auto")
    {
        // Line-based "key = value" translates cleanly in Google Translate without breaking JSON syntax.
        var sb = new StringBuilder();
        foreach (var kv in Translations["en"])
        {
            sb.Append(kv.Key).Append(" = ").AppendLine(kv.Value);
        }
        string sample = sb.ToString();
        if (sample.Length > 3800)
            sample = sample[..3800];
        return $"https://translate.google.com/?sl=en&tl={Uri.EscapeDataString(targetLang)}&text={Uri.EscapeDataString(sample)}&op=translate";
    }

    public int ImportCustomTranslation(string rawInput)
    {
        if (!TryParseDictionary(rawInput, out var parsed) || parsed.Count == 0)
            throw new FormatException("Nie udało się odczytać tłumaczenia (oczekiwano JSON lub linii 'Klucz = Wartość').");

        _customStrings = parsed;
        Preferences.Default.Set(CustomJsonPrefKey, JsonSerializer.Serialize(parsed, PrettyJsonOpts));
        _currentLanguage = "custom";
        Preferences.Default.Set(LangPrefKey, "custom");
        NotifyLanguageChanged();
        return parsed.Count;
    }

    private void NotifyLanguageChanged()
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(CurrentLanguage)));
    }

    private bool IsKnownLanguage(string code) =>
        code == "custom" || Translations.ContainsKey(code);

    private static bool TryParseDictionary(string rawInput, out Dictionary<string, string> result)
    {
        result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(rawInput))
            return false;

        string trimmed = rawInput.Trim();
        if (trimmed.StartsWith('{'))
        {
            try
            {
                var doc = JsonSerializer.Deserialize<Dictionary<string, string>>(trimmed);
                if (doc is not null && doc.Count > 0)
                {
                    foreach (var kv in doc)
                    {
                        if (!string.IsNullOrWhiteSpace(kv.Key) && !string.IsNullOrWhiteSpace(kv.Value))
                            result[kv.Key.Trim()] = kv.Value.Trim();
                    }
                    return result.Count > 0;
                }
            }
            catch
            {
                // Fall back to line-based parsing below if Google Translate altered JSON quotes
            }
        }

        foreach (string rawLine in trimmed.Split('\n'))
        {
            string line = rawLine.Trim().TrimEnd(',');
            if (string.IsNullOrWhiteSpace(line) || line == "{" || line == "}")
                continue;

            int sep = line.IndexOf('=');
            if (sep <= 0)
                sep = line.IndexOf(':');
            if (sep <= 0)
                continue;

            string key = line[..sep].Trim().Trim('"', '\'', '„', '”', ' ');
            string val = line[(sep + 1)..].Trim().Trim('"', '\'', '„', '”');
            if (!string.IsNullOrWhiteSpace(key) && !string.IsNullOrWhiteSpace(val) && Translations["en"].ContainsKey(key))
            {
                result[key] = val;
            }
        }

        return result.Count > 0;
    }

    private static readonly Dictionary<string, Dictionary<string, string>> Translations = new(StringComparer.Ordinal)
    {
        ["en"] = new(StringComparer.Ordinal)
        {
            ["ToolbarSettings"] = "Settings",
            ["HeaderSubtitle"] = "Zero-Knowledge E2EE • NORT-1 Protocol",
            ["HeaderDesc"] = "Remote OpenWrt & full LuCI management without opening WAN ports (Nostr + AES-256-GCM).",
            ["NoRoutersTitle"] = "No paired routers",
            ["NoRoutersDesc"] = "Install nopenwrtremote + luci-app-nopenwrtremote on your router and scan the QR code in LuCI.",
            ["ConnectBtn"] = "Connect (E2EE tunnel)",
            ["DeleteBtn"] = "Delete",
            ["PairBtn"] = "+ Pair router (QR Code / Link)",
            ["ConnectingStatus"] = "Establishing E2EE tunnel to {0}...",
            ["ConnectError"] = "Connection error: {0}",
            ["PairPageTitle"] = "Pair router",
            ["PairDeviceLabel"] = "This device name (visible in LuCI):",
            ["PairDevicePlaceholder"] = "e.g. Pixel 9",
            ["PairManualLabel"] = "Or paste pairing URI (nopenwrt://pair?...):",
            ["PairManualBtn"] = "Pair manually",
            ["PairPrompt"] = "Scan the QR code in LuCI (Services → nOpenWrtRemote) or paste the pairing link.",
            ["PairSending"] = "Sending encrypted Nostr request to {0}...",
            ["PairSuccess"] = "Paired successfully with {0}!",
            ["PairError"] = "Pairing error: {0}",
            ["OpenFullLuciBtn"] = "Open full LuCI (E2EE)",
            ["SystemSection"] = "OpenWrt System",
            ["ModelFmt"] = "Model: {0}",
            ["ReleaseFmt"] = "Version: {0}",
            ["UptimeFmt"] = "Uptime: {0}",
            ["LoadFmt"] = "CPU Load (1m / 5m): {0}",
            ["RamSection"] = "RAM Memory",
            ["WanSection"] = "WAN & Clients",
            ["WanFmt"] = "WAN: {0}",
            ["WanConnectedFmt"] = "Connected ({0})",
            ["WanDisconnected"] = "Disconnected",
            ["ClientsFmt"] = "Known hosts / clients: {0}",
            ["RefreshUbusBtn"] = "Refresh ubus",
            ["DisconnectBtn"] = "Disconnect",
            ["TunnelActive"] = "E2EE tunnel active",
            ["TunnelNoActive"] = "No active tunnel.",
            ["TunnelNeedCreds"] = "E2EE active • Save LuCI password for telemetry",
            ["LuciCredsTitle"] = "LuCI / ubus credentials",
            ["LuciCredsSavedHint"] = "Password saved in Android SecureStorage (used for ubus & LuCI auto-fill).",
            ["LuciCredsMissingHint"] = "Enter your router LuCI password to load system telemetry automatically.",
            ["LuciUserPlaceholder"] = "Username (root)",
            ["LuciPassPlaceholder"] = "LuCI password",
            ["SaveCredsBtn"] = "Save password",
            ["ClearCredsBtn"] = "Clear",
            ["EditCredsBtn"] = "LuCI password",
            ["CredsSavedMsg"] = "LuCI credentials saved.",
            ["CredsClearedMsg"] = "Saved LuCI password removed.",
            ["CredsInvalidMsg"] = "Login failed: check username or password.",
            ["LuciPageTitle"] = "Full LuCI (E2EE)",
            ["ReloadBtn"] = "Reload",
            ["DashboardBtn"] = "Dashboard",
            ["ConnectShortBtn"] = "Connect",
            ["ReconnectingMsg"] = "Connecting...",
            ["RenameBtn"] = "Edit",
            ["RenameRouterTitle"] = "Rename router",
            ["RenameRouterPrompt"] = "Enter a new display name for this router:",
            ["SaveBtn"] = "Save",
            ["CancelBtn"] = "Cancel",
            ["MacrosSection"] = "Script Macros (E2EE SSH)",
            ["MacroWifiToggleBtn"] = "Wi-Fi On / Off",
            ["MacroWifiStatusBtn"] = "Wi-Fi & DHCP",
            ["MacroRestartNetBtn"] = "Restart Network",
            ["MacroRestartFwBtn"] = "Restart Firewall",
            ["MacroPingBtn"] = "Ping 1.1.1.1",
            ["MacroRebootBtn"] = "Reboot Router",
            ["MacroCustomBtn"] = "Custom Script (SSH)...",
            ["MacroCustomPrompt"] = "Enter shell command to execute on the router:",
            ["MacroRunAccept"] = "Run",
            ["MacroNeedCreds"] = "Save your router password (Edit login/password) to run SSH macros.",
            ["MacroConfirmNet"] = "Restarting network interfaces may briefly interrupt the tunnel. Continue?",
            ["MacroConfirmReboot"] = "Are you sure you want to reboot the router?",
            ["MacroConfirmAction"] = "Execute this macro on the router?",
            ["DeleteMacroTitle"] = "Delete macro",
            ["DeleteMacroConfirmFmt"] = "Are you sure you want to delete macro \"{0}\"?",
            ["MacroEditorAddTitle"] = "New Macro",
            ["MacroEditorEditTitle"] = "Edit Macro",
            ["MacroNameLabel"] = "Macro name",
            ["MacroNamePlaceholder"] = "e.g. Guest Wi-Fi On / Off",
            ["MacroExecLabel"] = "Execute script (SSH)",
            ["MacroStatusLabel"] = "Status script (optional)",
            ["MacroStatusHint"] = "Output format: ON|text, OFF|text, WARN|text, or OK|number",
            ["MacroRequireConfirmLabel"] = "Ask confirmation before running",
            ["MacroAiTitle"] = "AI Prompt Template",
            ["MacroAiDesc"] = "Describe what you want, copy the prompt and paste it into ChatGPT / Gemini / Claude.",
            ["MacroAiGoalPlaceholder"] = "Goal, e.g. Toggle guest Wi-Fi",
            ["MacroAiCopyBtn"] = "Copy AI prompt template",
            ["MacroAiCopiedMsg"] = "AI prompt copied to clipboard.",
            ["MacroNameRequiredMsg"] = "Enter a macro name.",
            ["MacroExecRequiredMsg"] = "Enter an execute script.",
            ["DisconnectClientTitle"] = "Disconnect client",
            ["DisconnectClientConfirmFmt"] = "Disconnect {0} ({1}) from the router?",
            ["DisconnectClientBtn"] = "Disconnect",
            ["SettingsTitle"] = "Settings",
            ["IdentitySection"] = "Device Identity (Nostr npub)",
            ["CopyNpubBtn"] = "Copy npub",
            ["RelaySection"] = "Default Nostr Relay (WSS)",
            ["SaveRelayBtn"] = "Save relay",
            ["BiometricTitle"] = "Biometric lock",
            ["BiometricDesc"] = "Require fingerprint / PIN on startup",
            ["LanguageSection"] = "App Language",
            ["LanguageDesc"] = "Choose a built-in language or import your own Google Translate translation.",
            ["CustomTransTitle"] = "Custom translation (Google Translate)",
            ["CopyTemplateBtn"] = "Copy EN template",
            ["OpenGoogleTranslateBtn"] = "Open Google Translate",
            ["ImportCustomBtn"] = "Apply custom translation",
            ["CustomTransPlaceholder"] = "Paste translated JSON or 'Key = Value' lines here...",
            ["ClearCacheBtn"] = "Clear local /luci-static/* cache",
            ["PrivacyBtn"] = "Privacy Policy (gfmm.eu)",
            ["FooterProto"] = "NORT-1 Protocol • NIP-44 v2 + Ephemeral ECDH + AES-256-GCM",
            ["OpenSshBtn"] = "SSH Console (E2EE)",
            ["SshPageTitle"] = "SSH Console (E2EE)",
            ["SshReady"] = "Enter SSH credentials or use saved password.",
            ["SshConnecting"] = "Opening E2EE SSH session...",
            ["SshConnected"] = "SSH Connected",
            ["SshDisconnected"] = "SSH Disconnected.",
            ["SshConnectBtn"] = "Connect SSH",
            ["SshCmdPlaceholder"] = "Enter shell command...",
            ["InstallRouterBtn"] = "+ Install on router (LAN SSH)",
            ["InstallPageTitle"] = "Router Package Installer",
            ["InstallHeader"] = "Automatic OpenWrt installation over LAN SSH",
            ["InstallDesc"] = "Connects to your router on local Wi-Fi, detects opkg/apk & architecture, installs nopenwrtremote + LuCI UI, and pairs automatically.",
            ["InstallCustomUrlPlaceholder"] = "Optional custom .ipk/.zip URL (leave empty for GitHub Releases)",
            ["InstallStartBtn"] = "Install & Pair Router",
            ["PremiumSection"] = "Premium • Remove Ads",
            ["PremiumDesc"] = "One-time Play Store purchase (remove_ads_lifetime) disables AdMob banners permanently.",
            ["PurchaseRemoveAdsBtn"] = "Remove Ads (Premium)",
            ["RestorePurchasesBtn"] = "Restore purchase"
        },
        ["pl"] = new(StringComparer.Ordinal)
        {
            ["ToolbarSettings"] = "Ustawienia",
            ["HeaderSubtitle"] = "Zero-Knowledge E2EE • Protokół NORT-1",
            ["HeaderDesc"] = "Zdalne zarządzanie OpenWrt i pełnym LuCI bez otwierania portów WAN (Nostr + AES-256-GCM).",
            ["NoRoutersTitle"] = "Brak sparowanych routerów",
            ["NoRoutersDesc"] = "Zainstaluj pakiet nopenwrtremote + luci-app-nopenwrtremote na routerze i zeskanuj kod QR w LuCI.",
            ["ConnectBtn"] = "Połącz (tunel E2EE)",
            ["DeleteBtn"] = "Usuń",
            ["PairBtn"] = "+ Sparuj router (Kod QR / Link)",
            ["ConnectingStatus"] = "Zestawianie tunelu E2EE z {0}...",
            ["ConnectError"] = "Błąd połączenia: {0}",
            ["PairPageTitle"] = "Parowanie routera",
            ["PairDeviceLabel"] = "Nazwa tego urządzenia (widoczna w LuCI):",
            ["PairDevicePlaceholder"] = "np. Pixel 9",
            ["PairManualLabel"] = "Lub wklej URI parowania (nopenwrt://pair?...):",
            ["PairManualBtn"] = "Sparuj ręcznie",
            ["PairPrompt"] = "Zeskanuj kod QR z panelu LuCI (Services → nOpenWrtRemote) lub wklej link parowania.",
            ["PairSending"] = "Wysyłanie zaszyfrowanego żądania Nostr do {0}...",
            ["PairSuccess"] = "Sparowano pomyślnie z {0}!",
            ["PairError"] = "Błąd parowania: {0}",
            ["OpenFullLuciBtn"] = "Otwórz pełne LuCI (E2EE)",
            ["SystemSection"] = "System OpenWrt",
            ["ModelFmt"] = "Model: {0}",
            ["ReleaseFmt"] = "Wersja: {0}",
            ["UptimeFmt"] = "Czas pracy: {0}",
            ["LoadFmt"] = "Obciążenie CPU (1m / 5m): {0}",
            ["RamSection"] = "Pamięć RAM",
            ["WanSection"] = "Sieć WAN i klienci",
            ["WanFmt"] = "WAN: {0}",
            ["WanConnectedFmt"] = "Połączono ({0})",
            ["WanDisconnected"] = "Rozłączono",
            ["ClientsFmt"] = "Znane hosty / klienci: {0}",
            ["RefreshUbusBtn"] = "Odśwież ubus",
            ["DisconnectBtn"] = "Rozłącz tunel",
            ["TunnelActive"] = "Tunel E2EE aktywny",
            ["TunnelNoActive"] = "Brak aktywnego tunelu.",
            ["TunnelNeedCreds"] = "Tunel E2EE aktywny • Podaj hasło LuCI dla telemetrii",
            ["LuciCredsTitle"] = "Hasło do LuCI / ubus",
            ["LuciCredsSavedHint"] = "Hasło zapisane w SecureStorage (automatyczny ubus + autouzupełnianie LuCI).",
            ["LuciCredsMissingHint"] = "Podaj hasło routera LuCI, aby pobierać model, wersję, RAM i WAN przez ubus.",
            ["LuciUserPlaceholder"] = "Login (root)",
            ["LuciPassPlaceholder"] = "Hasło do LuCI",
            ["SaveCredsBtn"] = "Zapisz hasło",
            ["ClearCredsBtn"] = "Usuń hasło",
            ["EditCredsBtn"] = "Hasło LuCI",
            ["CredsSavedMsg"] = "Zapisano dane logowania LuCI.",
            ["CredsClearedMsg"] = "Usunięto zapisane hasło LuCI.",
            ["CredsInvalidMsg"] = "Błąd logowania ubus: sprawdź login lub hasło.",
            ["LuciPageTitle"] = "Pełne LuCI (E2EE)",
            ["ReloadBtn"] = "Odśwież",
            ["DashboardBtn"] = "Pulpit",
            ["ConnectShortBtn"] = "Połącz",
            ["ReconnectingMsg"] = "Łączenie...",
            ["RenameBtn"] = "Edytuj",
            ["RenameRouterTitle"] = "Zmień nazwę routera",
            ["RenameRouterPrompt"] = "Podaj nową nazwę wyświetlaną dla tego routera:",
            ["SaveBtn"] = "Zapisz",
            ["CancelBtn"] = "Anuluj",
            ["MacrosSection"] = "Makra i skrypty (E2EE SSH)",
            ["MacroWifiToggleBtn"] = "Wi-Fi Wł. / Wył.",
            ["MacroWifiStatusBtn"] = "Status Wi-Fi / DHCP",
            ["MacroRestartNetBtn"] = "Restart Sieci",
            ["MacroRestartFwBtn"] = "Restart Zapory",
            ["MacroPingBtn"] = "Ping 1.1.1.1",
            ["MacroRebootBtn"] = "Restart Routera",
            ["MacroCustomBtn"] = "Własny skrypt (SSH)...",
            ["MacroCustomPrompt"] = "Podaj komendę shell do wykonania na routerze:",
            ["MacroRunAccept"] = "Uruchom",
            ["MacroNeedCreds"] = "Zapisz hasło routera (Edytuj login/hasło), aby uruchamiać makra SSH.",
            ["MacroConfirmNet"] = "Restart interfejsów sieciowych może chwilowo przerwać tunel. Kontynuować?",
            ["MacroConfirmReboot"] = "Czy na pewno chcesz zrestartować router?",
            ["MacroConfirmAction"] = "Czy na pewno uruchomić to makro na routerze?",
            ["DeleteMacroTitle"] = "Usuń makro",
            ["DeleteMacroConfirmFmt"] = "Czy na pewno chcesz usunąć makro „{0}”?",
            ["MacroEditorAddTitle"] = "Nowe makro",
            ["MacroEditorEditTitle"] = "Edytuj makro",
            ["MacroNameLabel"] = "Nazwa makra",
            ["MacroNamePlaceholder"] = "np. Wi-Fi gościnne Wł. / Wył.",
            ["MacroExecLabel"] = "Skrypt wykonywany (SSH)",
            ["MacroStatusLabel"] = "Skrypt statusu (opcjonalnie)",
            ["MacroStatusHint"] = "Format wyjścia: ON|tekst, OFF|tekst, WARN|tekst lub OK|liczba",
            ["MacroRequireConfirmLabel"] = "Pytaj o potwierdzenie przed uruchomieniem",
            ["MacroAiTitle"] = "Szablon zapytania do AI",
            ["MacroAiDesc"] = "Opisz co ma robić makro, skopiuj szablon i wklej do Gemini / ChatGPT / Claude.",
            ["MacroAiGoalPlaceholder"] = "Cel, np. Włącz/wyłącz sieć gościnną Wi-Fi",
            ["MacroAiCopyBtn"] = "Kopiuj szablon dla AI",
            ["MacroAiCopiedMsg"] = "Skopiowano szablon zapytania do schowka.",
            ["MacroNameRequiredMsg"] = "Podaj nazwę makra.",
            ["MacroExecRequiredMsg"] = "Podaj skrypt wykonywany.",
            ["DisconnectClientTitle"] = "Rozłącz klienta",
            ["DisconnectClientConfirmFmt"] = "Czy na pewno rozłączyć {0} ({1})?",
            ["DisconnectClientBtn"] = "Rozłącz",
            ["SettingsTitle"] = "Ustawienia",
            ["IdentitySection"] = "Tożsamość urządzenia (Nostr npub)",
            ["CopyNpubBtn"] = "Kopiuj npub",
            ["RelaySection"] = "Domyślny przekaźnik Nostr (WSS)",
            ["SaveRelayBtn"] = "Zapisz relay",
            ["BiometricTitle"] = "Blokada biometryczna",
            ["BiometricDesc"] = "Wymagaj odcisku palca / PIN przy starcie",
            ["LanguageSection"] = "Język aplikacji",
            ["LanguageDesc"] = "Wybierz wbudowany język lub dodaj własne tłumaczenie z Translator Google.",
            ["CustomTransTitle"] = "Własne tłumaczenie (Google Translator)",
            ["CopyTemplateBtn"] = "Kopiuj szablon (EN)",
            ["OpenGoogleTranslateBtn"] = "Otwórz Google Translator",
            ["ImportCustomBtn"] = "Zastosuj własne tłumaczenie",
            ["CustomTransPlaceholder"] = "Wklej tutaj przetłumaczony JSON lub linie 'Klucz = Wartość'...",
            ["ClearCacheBtn"] = "Wyczyść lokalny cache /luci-static/*",
            ["PrivacyBtn"] = "Polityka prywatności (gfmm.eu)",
            ["FooterProto"] = "Protokół NORT-1 • NIP-44 v2 + Ephemeral ECDH + AES-256-GCM",
            ["OpenSshBtn"] = "Konsola SSH (E2EE)",
            ["SshPageTitle"] = "Konsola SSH (E2EE)",
            ["SshReady"] = "Podaj hasło SSH lub użyj zapisanego hasła LuCI.",
            ["SshConnecting"] = "Zestawianie sesji SSH po tunelu E2EE...",
            ["SshConnected"] = "Połączono SSH",
            ["SshDisconnected"] = "Rozłączono SSH.",
            ["SshConnectBtn"] = "Połącz SSH",
            ["SshCmdPlaceholder"] = "Wpisz polecenie powłoki...",
            ["InstallRouterBtn"] = "+ Zainstaluj na routerze (LAN SSH)",
            ["InstallPageTitle"] = "Instalator pakietu na routerze",
            ["InstallHeader"] = "Automatyczna instalacja na OpenWrt przez LAN SSH",
            ["InstallDesc"] = "Łączy się z routerem w lokalnym Wi-Fi, wykrywa opkg/apk i architekturę, instaluje pakiet nopenwrtremote + LuCI oraz paruje telefon.",
            ["InstallCustomUrlPlaceholder"] = "Opcjonalny własny link .ipk/.zip (puste = GitHub Releases)",
            ["InstallStartBtn"] = "Zainstaluj i sparuj router",
            ["PremiumSection"] = "Premium • Usuń reklamy",
            ["PremiumDesc"] = "Jednorazowy zakup w Google Play (remove_ads_lifetime) trwale wyłącza banery AdMob.",
            ["PurchaseRemoveAdsBtn"] = "Usuń reklamy (Premium)",
            ["RestorePurchasesBtn"] = "Przywróć zakup"
        },
        ["de"] = new(StringComparer.Ordinal)
        {
            ["ToolbarSettings"] = "Einstellungen",
            ["HeaderSubtitle"] = "Zero-Knowledge E2EE • NORT-1 Protokoll",
            ["HeaderDesc"] = "OpenWrt & vollständiges LuCI aus der Ferne verwalten ohne offene WAN-Ports (Nostr + AES-256-GCM).",
            ["NoRoutersTitle"] = "Keine gekoppelten Router",
            ["NoRoutersDesc"] = "Installiere nopenwrtremote + luci-app-nopenwrtremote auf dem Router und scanne den QR-Code in LuCI.",
            ["ConnectBtn"] = "Verbinden (E2EE-Tunnel)",
            ["DeleteBtn"] = "Löschen",
            ["PairBtn"] = "+ Router koppeln (QR-Code / Link)",
            ["ConnectingStatus"] = "E2EE-Tunnel zu {0} wird hergestellt...",
            ["ConnectError"] = "Verbindungsfehler: {0}",
            ["PairPageTitle"] = "Router koppeln",
            ["PairDeviceLabel"] = "Gerätename (sichtbar in LuCI):",
            ["PairDevicePlaceholder"] = "z.B. Pixel 9",
            ["PairManualLabel"] = "Oder Kopplungs-URI einfügen (nopenwrt://pair?...):",
            ["PairManualBtn"] = "Manuell koppeln",
            ["PairPrompt"] = "Scanne den QR-Code in LuCI (Services → nOpenWrtRemote) oder füge den Link ein.",
            ["PairSending"] = "Verschlüsselte Nostr-Anfrage an {0} wird gesendet...",
            ["PairSuccess"] = "Erfolgreich mit {0} gekoppelt!",
            ["PairError"] = "Kopplungsfehler: {0}",
            ["OpenFullLuciBtn"] = "Vollständiges LuCI öffnen (E2EE)",
            ["SystemSection"] = "OpenWrt-System",
            ["ModelFmt"] = "Modell: {0}",
            ["ReleaseFmt"] = "Version: {0}",
            ["UptimeFmt"] = "Laufzeit: {0}",
            ["LoadFmt"] = "CPU-Last (1m / 5m): {0}",
            ["RamSection"] = "RAM-Speicher",
            ["WanSection"] = "WAN & Clients",
            ["WanFmt"] = "WAN: {0}",
            ["WanConnectedFmt"] = "Verbunden ({0})",
            ["WanDisconnected"] = "Getrennt",
            ["ClientsFmt"] = "Bekannte Hosts / Clients: {0}",
            ["RefreshUbusBtn"] = "ubus aktualisieren",
            ["DisconnectBtn"] = "Trennen",
            ["TunnelActive"] = "E2EE-Tunnel aktiv",
            ["TunnelNoActive"] = "Kein aktiver Tunnel.",
            ["TunnelNeedCreds"] = "E2EE aktiv • LuCI-Passwort für Telemetrie speichern",
            ["LuciCredsTitle"] = "LuCI / ubus Zugangsdaten",
            ["LuciCredsSavedHint"] = "Passwort im Android SecureStorage gespeichert (ubus & LuCI).",
            ["LuciCredsMissingHint"] = "LuCI-Passwort eingeben, um Systemdaten automatisch zu laden.",
            ["LuciUserPlaceholder"] = "Benutzername (root)",
            ["LuciPassPlaceholder"] = "LuCI-Passwort",
            ["SaveCredsBtn"] = "Passwort speichern",
            ["ClearCredsBtn"] = "Löschen",
            ["EditCredsBtn"] = "LuCI-Passwort",
            ["CredsSavedMsg"] = "LuCI-Zugangsdaten gespeichert.",
            ["CredsClearedMsg"] = "Gespeichertes LuCI-Passwort entfernt.",
            ["CredsInvalidMsg"] = "Anmeldung fehlgeschlagen: Benutzer oder Passwort prüfen.",
            ["LuciPageTitle"] = "Vollständiges LuCI (E2EE)",
            ["ReloadBtn"] = "Neu laden",
            ["DashboardBtn"] = "Dashboard",
            ["SettingsTitle"] = "Einstellungen",
            ["IdentitySection"] = "Geräte-Identität (Nostr npub)",
            ["CopyNpubBtn"] = "npub kopieren",
            ["RelaySection"] = "Standard-Nostr-Relay (WSS)",
            ["SaveRelayBtn"] = "Relay speichern",
            ["BiometricTitle"] = "Biometrische Sperre",
            ["BiometricDesc"] = "Fingerabdruck / PIN beim Start verlangen",
            ["LanguageSection"] = "App-Sprache",
            ["LanguageDesc"] = "Integrierte Sprache wählen oder eigene Google-Übersetzung importieren.",
            ["CustomTransTitle"] = "Eigene Übersetzung (Google Übersetzer)",
            ["CopyTemplateBtn"] = "EN-Vorlage kopieren",
            ["OpenGoogleTranslateBtn"] = "Google Übersetzer öffnen",
            ["ImportCustomBtn"] = "Übersetzung anwenden",
            ["CustomTransPlaceholder"] = "Übersetztes JSON oder 'Key = Value'-Zeilen hier einfügen...",
            ["ClearCacheBtn"] = "Lokalen /luci-static/* Cache leeren",
            ["PrivacyBtn"] = "Datenschutz (gfmm.eu)",
            ["FooterProto"] = "NORT-1 Protokoll • NIP-44 v2 + Ephemeral ECDH + AES-256-GCM"
        },
        ["fr"] = new(StringComparer.Ordinal)
        {
            ["ToolbarSettings"] = "Paramètres",
            ["HeaderSubtitle"] = "Zero-Knowledge E2EE • Protocole NORT-1",
            ["HeaderDesc"] = "Gestion distante d'OpenWrt et LuCI complet sans ouvrir de ports WAN (Nostr + AES-256-GCM).",
            ["NoRoutersTitle"] = "Aucun routeur appairé",
            ["NoRoutersDesc"] = "Installez nopenwrtremote + luci-app-nopenwrtremote sur le routeur et scannez le QR code dans LuCI.",
            ["ConnectBtn"] = "Connecter (tunnel E2EE)",
            ["DeleteBtn"] = "Supprimer",
            ["PairBtn"] = "+ Appairer un routeur (QR / Lien)",
            ["ConnectingStatus"] = "Connexion E2EE à {0}...",
            ["ConnectError"] = "Erreur de connexion : {0}",
            ["PairPageTitle"] = "Appairer le routeur",
            ["PairDeviceLabel"] = "Nom de cet appareil (visible dans LuCI) :",
            ["PairDevicePlaceholder"] = "ex. Pixel 9",
            ["PairManualLabel"] = "Ou coller l'URI d'appairage (nopenwrt://pair?...) :",
            ["PairManualBtn"] = "Appairer manuellement",
            ["PairPrompt"] = "Scannez le QR code dans LuCI (Services → nOpenWrtRemote) ou collez le lien.",
            ["PairSending"] = "Envoi de la requête Nostr chiffrée à {0}...",
            ["PairSuccess"] = "Appairé avec succès à {0} !",
            ["PairError"] = "Erreur d'appairage : {0}",
            ["OpenFullLuciBtn"] = "Ouvrir LuCI complet (E2EE)",
            ["SystemSection"] = "Système OpenWrt",
            ["ModelFmt"] = "Modèle : {0}",
            ["ReleaseFmt"] = "Version : {0}",
            ["UptimeFmt"] = "Temps actif : {0}",
            ["LoadFmt"] = "Charge CPU (1m / 5m) : {0}",
            ["RamSection"] = "Mémoire RAM",
            ["WanSection"] = "WAN & Clients",
            ["WanFmt"] = "WAN : {0}",
            ["WanConnectedFmt"] = "Connecté ({0})",
            ["WanDisconnected"] = "Déconnecté",
            ["ClientsFmt"] = "Hôtes / clients connus : {0}",
            ["RefreshUbusBtn"] = "Actualiser ubus",
            ["DisconnectBtn"] = "Déconnecter",
            ["TunnelActive"] = "Tunnel E2EE actif",
            ["TunnelNoActive"] = "Aucun tunnel actif.",
            ["TunnelNeedCreds"] = "E2EE actif • Enregistrez le mot de passe LuCI",
            ["LuciCredsTitle"] = "Identifiants LuCI / ubus",
            ["LuciCredsSavedHint"] = "Mot de passe enregistré dans SecureStorage.",
            ["LuciCredsMissingHint"] = "Entrez le mot de passe LuCI pour charger la télémétrie.",
            ["LuciUserPlaceholder"] = "Utilisateur (root)",
            ["LuciPassPlaceholder"] = "Mot de passe LuCI",
            ["SaveCredsBtn"] = "Enregistrer",
            ["ClearCredsBtn"] = "Effacer",
            ["EditCredsBtn"] = "Mot de passe LuCI",
            ["CredsSavedMsg"] = "Identifiants LuCI enregistrés.",
            ["CredsClearedMsg"] = "Mot de passe LuCI supprimé.",
            ["CredsInvalidMsg"] = "Échec de connexion : vérifiez vos identifiants.",
            ["LuciPageTitle"] = "LuCI complet (E2EE)",
            ["ReloadBtn"] = "Recharger",
            ["DashboardBtn"] = "Tableau",
            ["SettingsTitle"] = "Paramètres",
            ["IdentitySection"] = "Identité de l'appareil (Nostr npub)",
            ["CopyNpubBtn"] = "Copier npub",
            ["RelaySection"] = "Relais Nostr par défaut (WSS)",
            ["SaveRelayBtn"] = "Enregistrer le relais",
            ["BiometricTitle"] = "Verrouillage biométrique",
            ["BiometricDesc"] = "Exiger empreinte / code PIN au démarrage",
            ["LanguageSection"] = "Langue de l'application",
            ["LanguageDesc"] = "Choisissez une langue ou importez votre traduction Google Traduction.",
            ["CustomTransTitle"] = "Traduction personnalisée (Google Traduction)",
            ["CopyTemplateBtn"] = "Copier modèle EN",
            ["OpenGoogleTranslateBtn"] = "Ouvrir Google Traduction",
            ["ImportCustomBtn"] = "Appliquer la traduction",
            ["CustomTransPlaceholder"] = "Collez le JSON traduit ou les lignes 'Key = Value' ici...",
            ["ClearCacheBtn"] = "Vider le cache /luci-static/*",
            ["PrivacyBtn"] = "Confidentialité (gfmm.eu)",
            ["FooterProto"] = "Protocole NORT-1 • NIP-44 v2 + Ephemeral ECDH + AES-256-GCM"
        },
        ["es"] = new(StringComparer.Ordinal)
        {
            ["ToolbarSettings"] = "Ajustes",
            ["HeaderSubtitle"] = "Zero-Knowledge E2EE • Protocolo NORT-1",
            ["HeaderDesc"] = "Gestión remota de OpenWrt y LuCI completo sin abrir puertos WAN (Nostr + AES-256-GCM).",
            ["NoRoutersTitle"] = "Sin routers emparejados",
            ["NoRoutersDesc"] = "Instala nopenwrtremote + luci-app-nopenwrtremote en el router y escanea el código QR en LuCI.",
            ["ConnectBtn"] = "Conectar (túnel E2EE)",
            ["DeleteBtn"] = "Eliminar",
            ["PairBtn"] = "+ Emparejar router (QR / Enlace)",
            ["ConnectingStatus"] = "Estableciendo túnel E2EE con {0}...",
            ["ConnectError"] = "Error de conexión: {0}",
            ["PairPageTitle"] = "Emparejar router",
            ["PairDeviceLabel"] = "Nombre del dispositivo (visible en LuCI):",
            ["PairDevicePlaceholder"] = "ej. Pixel 9",
            ["PairManualLabel"] = "O pega el URI de emparejamiento (nopenwrt://pair?...):",
            ["PairManualBtn"] = "Emparejar manualmente",
            ["PairPrompt"] = "Escanea el código QR en LuCI (Services → nOpenWrtRemote) o pega el enlace.",
            ["PairSending"] = "Enviando solicitud Nostr cifrada a {0}...",
            ["PairSuccess"] = "¡Emparejado con {0}!",
            ["PairError"] = "Error al emparejar: {0}",
            ["OpenFullLuciBtn"] = "Abrir LuCI completo (E2EE)",
            ["SystemSection"] = "Sistema OpenWrt",
            ["ModelFmt"] = "Modelo: {0}",
            ["ReleaseFmt"] = "Versión: {0}",
            ["UptimeFmt"] = "Tiempo activo: {0}",
            ["LoadFmt"] = "Carga CPU (1m / 5m): {0}",
            ["RamSection"] = "Memoria RAM",
            ["WanSection"] = "WAN y Clientes",
            ["WanFmt"] = "WAN: {0}",
            ["WanConnectedFmt"] = "Conectado ({0})",
            ["WanDisconnected"] = "Desconectado",
            ["ClientsFmt"] = "Hosts / clientes conocidos: {0}",
            ["RefreshUbusBtn"] = "Actualizar ubus",
            ["DisconnectBtn"] = "Desconectar",
            ["TunnelActive"] = "Túnel E2EE activo",
            ["TunnelNoActive"] = "Sin túnel activo.",
            ["TunnelNeedCreds"] = "E2EE activo • Guarda la contraseña de LuCI",
            ["LuciCredsTitle"] = "Credenciales LuCI / ubus",
            ["LuciCredsSavedHint"] = "Contraseña guardada en SecureStorage.",
            ["LuciCredsMissingHint"] = "Introduce la contraseña de LuCI para cargar la telemetría.",
            ["LuciUserPlaceholder"] = "Usuario (root)",
            ["LuciPassPlaceholder"] = "Contraseña LuCI",
            ["SaveCredsBtn"] = "Guardar",
            ["ClearCredsBtn"] = "Borrar",
            ["EditCredsBtn"] = "Contraseña LuCI",
            ["CredsSavedMsg"] = "Credenciales de LuCI guardadas.",
            ["CredsClearedMsg"] = "Contraseña de LuCI eliminada.",
            ["CredsInvalidMsg"] = "Error de acceso: verifica usuario y contraseña.",
            ["LuciPageTitle"] = "LuCI completo (E2EE)",
            ["ReloadBtn"] = "Recargar",
            ["DashboardBtn"] = "Panel",
            ["SettingsTitle"] = "Ajustes",
            ["IdentitySection"] = "Identidad del dispositivo (Nostr npub)",
            ["CopyNpubBtn"] = "Copiar npub",
            ["RelaySection"] = "Relay Nostr predeterminado (WSS)",
            ["SaveRelayBtn"] = "Guardar relay",
            ["BiometricTitle"] = "Bloqueo biométrico",
            ["BiometricDesc"] = "Requerir huella / PIN al iniciar",
            ["LanguageSection"] = "Idioma de la aplicación",
            ["LanguageDesc"] = "Elige un idioma o importa tu traducción desde Google Translate.",
            ["CustomTransTitle"] = "Traducción personalizada (Google Translate)",
            ["CopyTemplateBtn"] = "Copiar plantilla EN",
            ["OpenGoogleTranslateBtn"] = "Abrir Google Translate",
            ["ImportCustomBtn"] = "Aplicar traducción",
            ["CustomTransPlaceholder"] = "Pega aquí el JSON traducido o líneas 'Key = Value'...",
            ["ClearCacheBtn"] = "Limpiar caché /luci-static/*",
            ["PrivacyBtn"] = "Política de privacidad (gfmm.eu)",
            ["FooterProto"] = "Protocolo NORT-1 • NIP-44 v2 + Ephemeral ECDH + AES-256-GCM"
        },
        ["uk"] = new(StringComparer.Ordinal)
        {
            ["ToolbarSettings"] = "Налаштування",
            ["HeaderSubtitle"] = "Zero-Knowledge E2EE • Протокол NORT-1",
            ["HeaderDesc"] = "Віддалене керування OpenWrt та повним LuCI без відкриття портів WAN (Nostr + AES-256-GCM).",
            ["NoRoutersTitle"] = "Немає підключених роутерів",
            ["NoRoutersDesc"] = "Встановіть nopenwrtremote + luci-app-nopenwrtremote на роутері та відскануйте QR-код у LuCI.",
            ["ConnectBtn"] = "Підключити (E2EE тунель)",
            ["DeleteBtn"] = "Видалити",
            ["PairBtn"] = "+ Додати роутер (QR-код / Посилання)",
            ["ConnectingStatus"] = "Встановлення E2EE тунелю з {0}...",
            ["ConnectError"] = "Помилка підключення: {0}",
            ["PairPageTitle"] = "Сполучення роутера",
            ["PairDeviceLabel"] = "Назва цього пристрою (видна в LuCI):",
            ["PairDevicePlaceholder"] = "напр. Pixel 9",
            ["PairManualLabel"] = "Або вставте URI сполучення (nopenwrt://pair?...):",
            ["PairManualBtn"] = "Сполучити вручну",
            ["PairPrompt"] = "Відскануйте QR-код у LuCI (Services → nOpenWrtRemote) або вставте посилання.",
            ["PairSending"] = "Надсилання зашифрованого запиту Nostr до {0}...",
            ["PairSuccess"] = "Успішно сполучено з {0}!",
            ["PairError"] = "Помилка сполучення: {0}",
            ["OpenFullLuciBtn"] = "Відкрити повний LuCI (E2EE)",
            ["SystemSection"] = "Система OpenWrt",
            ["ModelFmt"] = "Модель: {0}",
            ["ReleaseFmt"] = "Версія: {0}",
            ["UptimeFmt"] = "Час роботи: {0}",
            ["LoadFmt"] = "Навантаження CPU (1м / 5м): {0}",
            ["RamSection"] = "Пам'ять RAM",
            ["WanSection"] = "WAN та клієнти",
            ["WanFmt"] = "WAN: {0}",
            ["WanConnectedFmt"] = "Підключено ({0})",
            ["WanDisconnected"] = "Відключено",
            ["ClientsFmt"] = "Відомі хости / клієнти: {0}",
            ["RefreshUbusBtn"] = "Оновити ubus",
            ["DisconnectBtn"] = "Відключити",
            ["TunnelActive"] = "E2EE тунель активний",
            ["TunnelNoActive"] = "Немає активного тунелю.",
            ["TunnelNeedCreds"] = "E2EE активний • Збережіть пароль LuCI для телеметрії",
            ["LuciCredsTitle"] = "Облікові дані LuCI / ubus",
            ["LuciCredsSavedHint"] = "Пароль збережено у SecureStorage.",
            ["LuciCredsMissingHint"] = "Введіть пароль LuCI для автоматичного завантаження телеметрії.",
            ["LuciUserPlaceholder"] = "Логін (root)",
            ["LuciPassPlaceholder"] = "Пароль LuCI",
            ["SaveCredsBtn"] = "Зберегти пароль",
            ["ClearCredsBtn"] = "Видалити",
            ["EditCredsBtn"] = "Пароль LuCI",
            ["CredsSavedMsg"] = "Облікові дані LuCI збережено.",
            ["CredsClearedMsg"] = "Збережений пароль LuCI видалено.",
            ["CredsInvalidMsg"] = "Помилка входу: перевірте логін або пароль.",
            ["LuciPageTitle"] = "Повний LuCI (E2EE)",
            ["ReloadBtn"] = "Оновити",
            ["DashboardBtn"] = "Панель",
            ["SettingsTitle"] = "Налаштування",
            ["IdentitySection"] = "Ідентифікатор пристрою (Nostr npub)",
            ["CopyNpubBtn"] = "Копіювати npub",
            ["RelaySection"] = "Типовий релей Nostr (WSS)",
            ["SaveRelayBtn"] = "Зберегти релей",
            ["BiometricTitle"] = "Біометричне блокування",
            ["BiometricDesc"] = "Вимагати відбиток / PIN при запуску",
            ["LanguageSection"] = "Мова додатку",
            ["LanguageDesc"] = "Оберіть вбудовану мову або імпортуйте власний переклад з Google Перекладача.",
            ["CustomTransTitle"] = "Власний переклад (Google Перекладач)",
            ["CopyTemplateBtn"] = "Копіювати шаблон EN",
            ["OpenGoogleTranslateBtn"] = "Відкрити Google Перекладач",
            ["ImportCustomBtn"] = "Застосувати переклад",
            ["CustomTransPlaceholder"] = "Вставте перекладений JSON або рядки 'Key = Value' сюди...",
            ["ClearCacheBtn"] = "Очистити локальний кеш /luci-static/*",
            ["PrivacyBtn"] = "Політика конфіденційності (gfmm.eu)",
            ["FooterProto"] = "Протокол NORT-1 • NIP-44 v2 + Ephemeral ECDH + AES-256-GCM"
        }
    };
}
