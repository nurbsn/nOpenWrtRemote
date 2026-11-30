# nOpenWrtRemote

> 🌐 **Languages / Języki:** [English](#english) • [Polski](#polski)

---

<a id="english"></a>
## English

Secure remote **OpenWrt (LuCI + ubus)** management from an **Android (.NET 10 MAUI)** app without opening any WAN ports, without a public IP (works behind CGNAT), and without Android `VpnService`.

### Security Architecture (NORT-1 Protocol)

```text
[nOpenWrtRemote (.NET 10 MAUI)]                [OpenWrt Router (behind NAT/CGNAT)]
  secp256k1 key in SecureStorage                 LuCI (uhttpd) 127.0.0.1 / LAN ONLY
  + Biometrics (AndroidX.Biometric)              WAN ports: 100% CLOSED
  LocalLuciProxyServer (127.0.0.1)                       ▲
          │                                              │
          │  1. Signaling: Nostr NIP-01 + NIP-44 v2      │  2. Outbound WSS connection
          │     (kind 24135/24136, BIP-340 Schnorr)      │     (TLS 1.3)
          ▼                                              │
  ┌──────────────────────────────────────────────────────┴──────────────────┐
  │       Cloudflare Workers + Durable Objects (relay.gfmm.eu)              │
  │  • NostrRelayDO: blind ephemeral event router (no disk database)        │
  │  • TunnelRoomDO: blind binary frame relay (WebSocket Hibernation)       │
  └─────────────────────────────────────────────────────────────────────────┘
          ▲                                              │
          └══ E2EE Tunnel: Ephemeral secp256k1 ECDH ═════┘
              + HKDF-SHA256 + AES-256-GCM (PFS)
              Forwards HTTP (LuCI) and /ubus JSON-RPC
```

### Key Features
1. **Zero WAN Exposure** — the OpenWrt C11 agent (`nopenwrtremote-agent`) makes outbound-only `wss://` connections and proxies traffic locally to LuCI/`uhttpd` on loopback/LAN.
2. **End-to-End Encrypted (Zero-Knowledge)** — both Nostr signaling (NIP-44 v2) and tunnel frames (ephemeral `secp256k1` ECDH + HKDF-SHA256 + directional **AES-256-GCM** with monotonic `uint64` counters) are encrypted end-to-end. The Cloudflare relay cannot read or decrypt traffic.
3. **Full Remote LuCI + Native ubus Dashboard** — native telemetry dashboard (model, OpenWrt version, uptime, CPU load, RAM, WAN, clients) with optional hardware-backed `SecureStorage` LuCI credentials, plus full **LuCI** served via local `127.0.0.1` loopback proxy with `/luci-static/*` caching.
4. **Multi-language UI + Custom Google Translate Import** — built-in PL, EN, DE, FR, ES, UK translations plus export/import of custom translations via Google Translate.
5. **Ultra-light C11 OpenWrt Agent** — `~65 KB` `.ipk` (`libmbedtls` + `libjson-c` + static `libsecp256k1`), compatible with 16 MB flash routers.

### Repository Structure
- `docs/PROTOCOL.md` — cryptographic & binary specification of **NORT-1**
- `docs/PLAY_STORE_CHECKLIST.md` — Google Play Console publishing checklist (`eu.gfmm.nopenwrtremote`)
- `cloudflare-relay/` — Cloudflare Worker + Durable Objects (`NostrRelayDO`, `TunnelRoomDO`) + landing & privacy pages
- `openwrt/agent/` — pure C11 daemon (`nopenwrtremote-agent`)
- `openwrt/luci-app-nopenwrtremote/` — native LuCI JS interface (offline SVG QR pairing, device management, UCI settings)
- `openwrt/scripts/` — OpenWrt 24.10 SDK `.ipk` build & install scripts
- `android-maui/` — **.NET 10 MAUI** Android app, Core library, `MockRouter`, and unit/E2E tests

### Quick Start
1. **Cloudflare Relay**: `cd cloudflare-relay && npm install && npx wrangler deploy`
2. **OpenWrt Packages**: `./openwrt/scripts/build-ipk.sh` (or download prebuilt `.ipk` artifacts from GitHub Actions)
3. **Pair**: Open **Services → nOpenWrtRemote** in LuCI, click **Pair Android Device (QR Code)**, and scan in the Android app.
4. **Build Android**: `cd android-maui && dotnet build src/nOpenWrtRemote.App/nOpenWrtRemote.App.csproj -f net10.0-android -c Release`

---

<a id="polski"></a>
## Polski

Bezpieczne, zdalne zarządzanie routerem **OpenWrt (LuCI + ubus)** z poziomu aplikacji **Android (.NET 10 MAUI)** bez otwierania żadnych portów na WAN, bez publicznego IP (działa za CGNAT) i bez `VpnService`.

### Architektura bezpieczeństwa (Protokół NORT-1)

- **Zero wystawiania LuCI na internet** — agent OpenWrt (`nopenwrtremote-agent` w czystym C11) wykonuje wyłącznie połączenia wychodzące (`wss://relay.gfmm.eu`) i przekazuje ruch lokalnie do LuCI/`ubus`.
- **Zero-Knowledge Cloudflare Relay** — sygnalizacja Nostr (NIP-44 v2, BIP-340 Schnorr) oraz tunel danych (efemeryczny ECDH `secp256k1` + HKDF-SHA256 + **AES-256-GCM** z licznikami `uint64` anti-replay) są w pełni szyfrowane End-to-End.
- **Pełne LuCI + Natywny Pulpit `ubus`** — podgląd modelu, wersji OpenWrt, czasu pracy, obciążenia CPU, RAM, WAN i klientów, opcjonalny bezpieczny zapis hasła LuCI w `SecureStorage` oraz pełne LuCI przez lokalne proxy `127.0.0.1` z cache `/luci-static/*`.
- **Wielojęzyczność + Własne tłumaczenia (Google Translator)** — wbudowane języki (PL, EN, DE, FR, ES, UK) oraz eksport/import własnych tłumaczeń.

### Szybki start
1. **Cloudflare Relay (`relay.gfmm.eu`)**: `cd cloudflare-relay && npm install && npm test && npx wrangler deploy`
2. **Budowa paczek `.ipk` OpenWrt**: `./openwrt/scripts/build-ipk.sh` (lub pobranie gotowych artefaktów z GitHub Actions)
3. **Parowanie**: w LuCI otwórz **Services → nOpenWrtRemote**, kliknij **Paruj urządzenie Android (Kod QR)** i zeskanuj kod w aplikacji.
4. **Test lokalny z `MockRouter`**:
   ```bash
   cd cloudflare-relay && npx wrangler dev --port 8787
   cd android-maui && dotnet run --project src/nOpenWrtRemote.MockRouter -- --relay ws://127.0.0.1:8787
   dotnet test tests/nOpenWrtRemote.Core.Tests/nOpenWrtRemote.Core.Tests.csproj
   ```
5. **Budowa aplikacji Android (.NET 10 MAUI)**:
   ```bash
   cd android-maui
   dotnet build src/nOpenWrtRemote.App/nOpenWrtRemote.App.csproj -f net10.0-android -c Release
   ```
   Szczegóły publikacji w Google Play opisano w [PLAY_STORE_CHECKLIST.md](docs/PLAY_STORE_CHECKLIST.md).
