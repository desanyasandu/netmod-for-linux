<p align="center">
  <img src="docs/logo.svg" width="96" alt="">
</p>

<h1 align="center">NetMod for Linux</h1>

<p align="center">
  A VPN client for SSH, Xray, DNS tunnels and OpenVPN, with a desktop app and a command line.<br>
  An unofficial, from-scratch Linux version of <a href="https://sourceforge.net/projects/netmodhttp/">NetMod Syna</a> for Windows.
</p>

<p align="center">
  <a href="https://github.com/desanyasandu/netmod-for-linux/releases/latest"><img src="https://img.shields.io/github/v/release/desanyasandu/netmod-for-linux?color=D64A25&label=download" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/platform-Linux%20amd64%20%7C%20arm64-555" alt="Linux, amd64 and arm64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--3.0-555" alt="GPL-3.0"></a>
</p>

<p align="center">
  <img src="docs/home.png" width="860" alt="The profile list while connected, in the light and the dark theme">
</p>

Add a server by link, QR code or file, press the button, and every app on the computer goes through it. NetMod for Linux covers the protocols and tools that NetMod users know from Windows. No code is shared with the original: the network core is written in Go, the interface in Python with Qt 6.

## Install

**Ubuntu, Debian, Mint** and other systems with `.deb` packages. Download the package from the [latest release](https://github.com/desanyasandu/netmod-for-linux/releases/latest), then run this in the download folder:

```bash
sudo apt install ./netmod-linux_1.0.0_amd64.deb
```

**Fedora, Arch and others.** Download the `.tar.gz`:

```bash
tar xzf netmod-linux-1.0.0-amd64.tar.gz
cd netmod-linux-1.0.0-amd64
sudo sh install.sh        # lists what is missing, if anything
```

On a 64-bit ARM computer such as a Raspberry Pi, take the `arm64` files. `uname -m` prints `x86_64` for amd64 and `aarch64` for arm64.

Then open **NetMod for Linux** from the menu, or run `netmod`. Do not start it as root; the installer gives the core the network permission it needs.

<details>
<summary>Remove it again</summary>

```bash
sudo apt remove netmod-linux   # .deb
sudo sh uninstall.sh           # .tar.gz, from the unpacked folder
```

Your profiles stay in `~/.config/netmod`.
</details>

## First connection

1. Copy a share link (`vless://`, `vmess://`, `trojan://`, `ss://`, …) and press <kbd>Ctrl</kbd>+<kbd>V</kbd> in the app. You can also scan a QR code from the screen, open a file, or press **+** and fill in a form.
2. Select the profile and press the round button.
3. The button now shows the connection time. **Ping** next to it measures the delay through the tunnel.

## What it does

### Protocols

| Type | Details |
|---|---|
| **SSH** | Password or key, HTTP or SOCKS5 proxy, custom payload, TLS with SNI, SlowDNS, UDP through UDPGW |
| **VMess, VLESS, Trojan** | TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP, mKCP; TLS, REALITY, Vision |
| **Shadowsocks** | AEAD and 2022 ciphers |
| **ShadowsocksR** | Stream ciphers, protocols and obfuscation |
| **WireGuard, Hysteria2** | UDP based |
| **DNSTT** | DNS tunnel over UDP, DoT or DoH |
| **OpenVPN** | Your `.ovpn` file, directly or through a proxy with payload and TLS |
| **SOCKS, HTTP** | As an upstream server |
| **Xray JSON** | Your own config, with a built-in editor |

### Connection

- **VPN mode** for the whole computer, or a **local proxy** only (SOCKS4/5 and HTTP on port 10808).
- **DNS leak protection.** Any DNS query, whatever server a program asks, is answered through the tunnel.
- **IPv6** goes through the tunnel or is blocked, so it cannot leak past it.
- **Reconnects** after a loss, a network change or sleep. Traffic stays inside the VPN while it does.
- TLS fragmentation, Mux and XUDP, FakeDNS, browser fingerprints, choice of DNS servers and MTU.

### Profiles

- Import and export by link, QR code (screen, image or clipboard), file, or drag and drop.
- Password-protected files, and locked ones with a note and an expiry date.
- Ping all profiles and sort them by speed.

### Tools

Payload generator, host checker with SNI test, HTTP ping, host to IP, What's My IP, UDP check, live log, and a Wi-Fi hotspot that shares the VPN.

## Screenshots

<table>
  <tr><td><img src="docs/ssh.png" alt="The SSH editor and the payload generator"></td></tr>
  <tr><td align="center">SSH editor and payload generator</td></tr>
  <tr><td><img src="docs/tools.png" alt="The host checker and the settings"></td></tr>
  <tr><td align="center">Host checker and settings</td></tr>
  <tr><td><img src="docs/share.png" alt="Sharing by QR code and the Xray JSON editor"></td></tr>
  <tr><td align="center">Sharing by QR code and the Xray JSON editor</td></tr>
</table>

The servers in the pictures are examples. This project does not provide servers or accounts.

## Without a desktop

The package includes `netmod-core`, which works alone, for example over SSH:

```bash
netmod-core check                        # can this computer use VPN mode?
netmod-core connect 'vless://…'          # connects until Ctrl+C
netmod-core connect --proxy server.nmx   # local proxy only
netmod-core cleanup                      # repairs the network if the core was killed
```

## What has been tested

Version 1.0.0 was tested on Ubuntu 26.04 (amd64, under WSL2) against test servers in isolated network namespaces.

| Area | State |
|---|---|
| Installing and removing, `.deb` and `.tar.gz` | Passed |
| VPN mode, DNS and IPv6 leaks, `systemd-resolved` | Passed |
| SSH with OpenSSH, reconnecting, changing networks | Passed |
| OpenVPN over UDP, TCP and through an HTTP proxy with login | Passed |
| Desktop app | Passed on X11 |
| Wi-Fi hotspot | Not tested on real Wi-Fi hardware |
| arm64 package | Built, not yet run on a device |
| ShadowsocksR `auth_*` protocols and obfuscation | Not tested against a server |
| Wayland, tray icon, other distributions | Not tested |

Reports from other systems are welcome: open an [issue](https://github.com/desanyasandu/netmod-for-linux/issues) with your distribution and the text of the log page. Remove server addresses and passwords first.

## Good to know

- **`.nm` files** that the Windows version encrypted or locked cannot be opened. That format is private to the original app. Ask for a share link instead.
- **Locked `.nmx` files** hide their details in the app. They do not stop a skilled person from reading a config that runs on their own computer.
- **The hotspot** needs NetworkManager and a Wi-Fi adapter with access point mode. Whether one adapter can receive and share Wi-Fi at the same time depends on its driver.
- **Shared computers:** `netmod-core` carries the capability `cap_net_admin`, so any user of the computer can change its network setup with it.
- **Under WSL**, DNS goes to Windows by default and not through the tunnel. Use a real Linux system for daily use.

## How it works

```mermaid
flowchart LR
    apps([All apps]) --> tun[TUN device<br>netmod0]
    apps -. DNS .-> dns[DNS forwarder]
    gui[Desktop app<br>Python, Qt 6] -- JSON over stdin/stdout --> core
    subgraph core [netmod-core, Go]
        tun --> out[SSH, Xray, DNSTT,<br>SSR or OpenVPN]
        dns --> out
    end
    out --> server([Your server])
```

There is no background service and nothing runs as root. The app starts the core as a child process, and the core takes the tunnel, routes and firewall rules down again when it stops.

| Folder | Content |
|---|---|
| [`core/`](core) | Network core: protocols, TUN, routing, DNS, tools |
| [`gui/`](gui) | Desktop app |
| [`packaging/`](packaging) | Builds the `.deb` and `.tar.gz` files |
| [`tests/`](tests) | VPN tests on real Linux |

## Build it yourself

You need Go 1.27.5 or newer and Python 3. This works on Linux, macOS and Windows:

```bash
git clone https://github.com/desanyasandu/netmod-for-linux
cd netmod-for-linux
python3 packaging/build.py --arch amd64,arm64   # results are in dist/
```

Xray JSON configs that use `geoip:` or `geosite:` lists need two data files. Put [`geoip.dat`](https://github.com/v2fly/geoip/releases) and [`dlc.dat`](https://github.com/v2fly/domain-list-community/releases) in a folder and add `--geo FOLDER`. The release packages include them.

<details>
<summary>Run the tests</summary>

```bash
# protocols, share links, payloads
(cd core && go test ./...)

# desktop app
(cd core && go build -o ../netmod-core ./cmd/netmod-core)
NETMOD_CORE=$PWD/netmod-core QT_QPA_PLATFORM=offscreen python3 gui/tests/test_gui.py

# VPN mode, leaks, SSH, OpenVPN; needs the installed package
sudo apt install curl dnsutils openssh-server openvpn xvfb dbus-x11
sudo tests/vpn_test.sh
```

The VPN tests run in network namespaces and leave the computer's own connection alone.
</details>

## Credits

- [NetMod Syna](https://sourceforge.net/projects/netmodhttp/), whose idea and design this app follows. Please support its author. This project is not made, endorsed or supported by them.
- [Xray-core](https://github.com/XTLS/Xray-core), [mihomo](https://github.com/MetaCubeX/mihomo), [tun2socks](https://github.com/xjasonlyu/tun2socks), [dnstt](https://www.bamsoftware.com/software/dnstt/), [uTLS](https://github.com/refraction-networking/utls) and [PyQt6](https://www.riverbankcomputing.com/software/pyqt/).
- GeoIP data: [v2fly/geoip](https://github.com/v2fly/geoip), which includes GeoLite2 data created by MaxMind.

## Licence

[GNU General Public License, version 3](LICENSE). The packages include the licences of all built-in software in `third-party.txt.gz`.

Use it only where you are allowed to, and follow the law and your network's rules.
