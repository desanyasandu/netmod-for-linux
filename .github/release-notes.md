The first release: a VPN client for Linux with SSH, VMess, VLESS, Trojan, Shadowsocks, ShadowsocksR, WireGuard, Hysteria2, DNSTT and OpenVPN. It has a desktop app and a command line.

## Which file?

| System | File |
|---|---|
| Ubuntu, Debian, Mint on a PC | `netmod-linux_1.0.0_amd64.deb` |
| The same on 64-bit ARM | `netmod-linux_1.0.0_arm64.deb` |
| Fedora, Arch and others | `netmod-linux-1.0.0-amd64.tar.gz` or `arm64` |

```bash
sudo apt install ./netmod-linux_1.0.0_amd64.deb
```

## Known limits

- The Wi-Fi hotspot, the arm64 package, Wayland and the tray icon have not been tested on real devices yet.
- ShadowsocksR `auth_*` protocols and obfuscation have not been tested against a server.
- Encrypted or locked `.nm` files of the Windows version cannot be opened.

This is an unofficial project, not made or supported by the author of NetMod Syna.
