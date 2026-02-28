# ProxyShare VPN - Android Proxy Server

A lightweight, non-root Android application that shares VPN and SOCKS5 proxies over your device's hotspot to other devices on your network.

## What It Does

ProxyShare turns your Android device into a proxy server, allowing you to:
- **Share VPN connections** — Route traffic from other devices through your phone's VPN
- **Share SOCKS5 proxies** — Expose SOCKS5 proxy access to network clients
- **Use hotspot as gateway** — Devices connect via your phone's Wi-Fi hotspot and transparently route through your configured proxy

Whether you're traveling, need unified network access, or want to route IoT devices through a VPN, ProxyShare makes it seamless.

## Requirements

- **Android 8.0 or higher** (API level 26+)
- **Non-root** — Works without device rooting; uses standard Android APIs
- **Rooted devices** — Also supported, but not required
- **Hotspot capability** — Device must support Wi-Fi hotspot
- **Upstream proxy/VPN** — Configure your preferred VPN or proxy before starting ProxyShare

## How It Works

ProxyShare implements a **dual-proxy architecture**:

1. **SOCKS5 Server** — Listens on port 1080, implements full SOCKS5 protocol for upstream proxy chaining
2. **HTTP CONNECT Server** — Listens on port 8080, handles HTTP/HTTPS tunneling via HTTP CONNECT method
3. **Foreground Service** — Runs with notification to maintain background operation
4. **Traffic Forwarding** — All incoming proxy traffic is forwarded through your configured upstream VPN/proxy

### Architecture Flow

```
Client Device (on hotspot)
       ↓
    (Proxy Request)
       ↓
[ProxyShare Android App]
   ├─ SOCKS5 Server (port 1080)
   └─ HTTP CONNECT Server (port 8080)
       ↓
   (Forward via upstream)
       ↓
[Your VPN / Upstream Proxy]
       ↓
    Internet
```

## Setup & Usage

### Installation

1. **Download/Build the APK**
   ```bash
   git clone https://github.com/leninkhaidem/proxy-share-vpn.git
   cd proxy-share-vpn
   ./gradlew assembleDebug
   ```
   APK will be at `app/build/outputs/apk/debug/app-debug.apk`

2. **Install on Android Device**
   - Transfer APK to device
   - Install via `adb`: `adb install app-debug.apk`
   - Or install manually via file manager

### Running the Proxy

1. **Enable Wi-Fi Hotspot**
   - Go to Settings → Hotspot & Tethering → Enable Wi-Fi Hotspot
   - Note your hotspot **SSID** and **IP address** (typically 192.168.43.1)

2. **Configure Upstream Proxy**
   - Open ProxyShare app
   - Enter your upstream VPN/proxy details (if using external proxy)
   - Or configure device-level VPN and ProxyShare will forward through it

3. **Start Proxy Service**
   - Tap "Start Proxy Server" in the app
   - App will request foreground service permission
   - Notification will show service is running

4. **Connect Client Devices**
   - Connect to your Android hotspot from other devices
   - Configure proxy settings on each client (see below)

### Configuring Client Devices

**For HTTP/HTTPS traffic:**
- Proxy: `<phone-hotspot-ip>` (e.g., `192.168.43.1`)
- Port: `8080`
- Protocol: HTTP

**For all traffic (SOCKS5):**
- SOCKS5 Server: `<phone-hotspot-ip>` (e.g., `192.168.43.1`)
- Port: `1080`

#### Windows/macOS/Linux
- Go to Network Settings → Proxy Settings
- Enter proxy IP and port (8080 for HTTP, 1080 for SOCKS5)

#### iOS
- Settings → Wi-Fi → Select hotspot → Configure Proxy
- Manual: Enter IP and port

#### Android
- Settings → Network & Internet → Proxy
- Enter IP and port

#### Browser (Chrome, Firefox)
- Settings → Proxy
- Enter IP and port (usually 8080 for HTTP)

## Tech Stack

- **Language:** Kotlin
- **Framework:** Android Framework (API 26+)
- **Key Components:**
  - `Socks5Server` — Full SOCKS5 protocol implementation
  - `HttpConnectServer` — HTTP CONNECT tunneling for HTTPS
  - `ProxyForegroundService` — Maintains background operation with notification
  - `EncryptedSharedPreferences` — Secure credential storage
  - `NetworkUtil` — Network detection and configuration

## Features

- ✅ **Non-root operation** — Works on any Android 8+ device
- ✅ **Dual protocol support** — SOCKS5 and HTTP CONNECT proxy
- ✅ **VPN passthrough** — Route through device's VPN connection
- ✅ **Background service** — Persistent operation with notification
- ✅ **Secure storage** — Encrypted configuration
- ✅ **Lightweight** — Minimal overhead and battery impact

## Project Structure

```
proxy-share-vpn/
├── app/
│   ├── src/
│   │   ├── main/
│   │   │   ├── java/com/proxyshare/vpn/
│   │   │   │   ├── ui/              # UI & MainActivity
│   │   │   │   ├── service/         # ProxyForegroundService
│   │   │   │   ├── proxy/           # SOCKS5 & HTTP CONNECT servers
│   │   │   │   └── util/            # Utilities (NetworkUtil, etc.)
│   │   │   └── AndroidManifest.xml
│   │   └── test/java/               # Unit tests
│   └── build.gradle.kts
├── gradle/
├── build.gradle.kts
├── settings.gradle.kts
├── gradlew
└── README.md
```

## Permissions

The app requests:
- `INTERNET` — To create proxy servers
- `CHANGE_NETWORK_STATE` — To manage network configuration
- `FOREGROUND_SERVICE` — To run proxy service in background
- `POST_NOTIFICATIONS` — To show running service notification

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Proxy not accessible | Check hotspot is enabled; verify client is on same network |
| Traffic not flowing | Ensure upstream VPN/proxy is configured; check app permissions |
| Service keeps stopping | Check "Battery optimization" settings; add app to whitelist |
| Port already in use | Check if another app is using 1080/8080; reboot device |

## License

[Add your license here]

## Contributing

Contributions welcome! Please submit issues and PRs.

---

**Made with ❤️ for network access anywhere**
