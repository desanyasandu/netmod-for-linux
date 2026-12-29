// Package profile defines server profiles and their share formats.
package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Profile types.
const (
	SSH         = "ssh"
	VMess       = "vmess"
	VLESS       = "vless"
	Trojan      = "trojan"
	Shadowsocks = "shadowsocks"
	SSR         = "ssr"
	Socks       = "socks"
	HTTP        = "http"
	WireGuard   = "wireguard"
	Hysteria2   = "hysteria2"
	DNSTT       = "dnstt"
	OpenVPN     = "openvpn"
	XrayJSON    = "xray_json"
)

// Profile is one saved server.
type Profile struct {
	ID     string `json:"id,omitempty"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Server string `json:"server,omitempty"`
	Port   int    `json:"port,omitempty"`

	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	UUID       string `json:"uuid,omitempty"`
	AlterID    int    `json:"alter_id,omitempty"`
	Method     string `json:"method,omitempty"` // cipher: vmess security, ss/ssr method
	Encryption string `json:"encryption,omitempty"`
	Flow       string `json:"flow,omitempty"`

	Stream   *Stream   `json:"stream,omitempty"`
	SSH      *SSHOpt   `json:"ssh,omitempty"`
	DNSTT    *DNSTTOpt `json:"dnstt,omitempty"`
	SSR      *SSROpt   `json:"ssr,omitempty"`
	WG       *WGOpt    `json:"wg,omitempty"`
	Hysteria *HyOpt    `json:"hysteria,omitempty"`
	OpenVPN  *OVPNOpt  `json:"openvpn,omitempty"`
	JSON     string    `json:"json,omitempty"`

	Note    string `json:"note,omitempty"`
	Locked  bool   `json:"locked,omitempty"`
	Expires string `json:"expires,omitempty"` // YYYY-MM-DD, last valid day
}

// Stream is the Xray transport and TLS configuration.
type Stream struct {
	Network     string `json:"network,omitempty"` // tcp ws grpc httpupgrade xhttp kcp
	HeaderType  string `json:"header_type,omitempty"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	Authority   string `json:"authority,omitempty"`
	Mode        string `json:"mode,omitempty"` // grpc: gun/multi, xhttp: auto/...
	Extra       string `json:"extra,omitempty"`
	Seed        string `json:"seed,omitempty"`

	Security      string `json:"security,omitempty"` // "" tls reality
	SNI           string `json:"sni,omitempty"`
	ALPN          string `json:"alpn,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	AllowInsecure bool   `json:"allow_insecure,omitempty"`
	PublicKey     string `json:"public_key,omitempty"`
	ShortID       string `json:"short_id,omitempty"`
	SpiderX       string `json:"spider_x,omitempty"`
	PinnedCert    string `json:"pinned_cert,omitempty"`
	ECH           string `json:"ech,omitempty"`
}

// SSHOpt configures how the SSH server is reached.
type SSHOpt struct {
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	HostKey    string `json:"host_key,omitempty"` // SHA256:... learned on first use

	Payload          string `json:"payload,omitempty"`
	UserAgent        string `json:"user_agent,omitempty"`
	ResponseReplacer string `json:"response_replacer,omitempty"`
	ResponsePosition int    `json:"response_position,omitempty"` // 0 = automatic

	ProxyType string `json:"proxy_type,omitempty"` // "" http socks5
	ProxyHost string `json:"proxy_host,omitempty"`
	ProxyPort int    `json:"proxy_port,omitempty"`
	ProxyUser string `json:"proxy_user,omitempty"`
	ProxyPass string `json:"proxy_pass,omitempty"`

	TLS         bool   `json:"tls,omitempty"`
	SNI         string `json:"sni,omitempty"`
	TLSVersion  string `json:"tls_version,omitempty"` // "" 1.0 1.1 1.2 1.3
	Fingerprint string `json:"fingerprint,omitempty"`

	SlowDNS bool   `json:"slowdns,omitempty"` // tunnel through Profile.DNSTT
	UDPGW   string `json:"udpgw,omitempty"`   // e.g. 127.0.0.1:7300
}

// DNSTTOpt describes a DNS tunnel.
type DNSTTOpt struct {
	Resolver   string `json:"resolver"`   // 1.1.1.1:53, 1.1.1.1:853, https://...
	NameServer string `json:"nameserver"` // tunnel domain
	PublicKey  string `json:"public_key"`
	UTLS       string `json:"utls,omitempty"`
}

// SSROpt holds the ShadowsocksR extras.
type SSROpt struct {
	Protocol      string `json:"protocol,omitempty"`
	ProtocolParam string `json:"protocol_param,omitempty"`
	Obfs          string `json:"obfs,omitempty"`
	ObfsParam     string `json:"obfs_param,omitempty"`
}

// WGOpt holds the WireGuard keys and tuning.
type WGOpt struct {
	PrivateKey   string `json:"private_key"`
	PublicKey    string `json:"public_key"`
	PresharedKey string `json:"preshared_key,omitempty"`
	Address      string `json:"address,omitempty"`     // comma separated
	AllowedIPs   string `json:"allowed_ips,omitempty"` // comma separated
	Reserved     string `json:"reserved,omitempty"`    // "1,2,3"
	MTU          int    `json:"mtu,omitempty"`
	KeepAlive    int    `json:"keepalive,omitempty"`
}

// HyOpt holds the Hysteria2 extras.
type HyOpt struct {
	ObfsPassword string `json:"obfs_password,omitempty"`
	Up           string `json:"up,omitempty"`
	Down         string `json:"down,omitempty"`
	Ports        string `json:"ports,omitempty"` // port hopping
}

// OVPNOpt holds an OpenVPN client configuration.
type OVPNOpt struct {
	Config    string `json:"config"`
	UseTunnel bool   `json:"use_tunnel,omitempty"` // apply the SSH-style proxy/payload/TLS options
}

// Parse decodes and validates a profile.
func Parse(data []byte) (*Profile, error) {
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("invalid profile: %w", err)
	}
	return &p, p.Validate()
}

// Addr is the server's host:port.
func (p *Profile) Addr() string {
	return net.JoinHostPort(strings.Trim(p.Server, "[]"), strconv.Itoa(p.Port))
}

// Validate reports the first problem that would keep the profile from working.
func (p *Profile) Validate() error {
	need := func(v, what string) error {
		if strings.TrimSpace(v) == "" {
			return errors.New(what + " is required")
		}
		return nil
	}
	server := func() error {
		if err := need(p.Server, "server address"); err != nil {
			return err
		}
		if p.Port < 1 || p.Port > 65535 {
			return errors.New("port must be between 1 and 65535")
		}
		return nil
	}
	dns := func() error {
		if p.DNSTT == nil {
			return errors.New("DNS tunnel settings are required")
		}
		return errors.Join(need(p.DNSTT.Resolver, "DNS resolver"), need(p.DNSTT.NameServer, "name server"), need(p.DNSTT.PublicKey, "public key"))
	}
	switch p.Type {
	case SSH:
		if p.SSH == nil {
			p.SSH = &SSHOpt{}
		}
		if p.SSH.SlowDNS {
			if err := dns(); err != nil {
				return err
			}
			if p.Server == "" { // the tunnel already ends at the SSH server
				p.Server, p.Port = "127.0.0.1", 22
			}
		} else if err := server(); err != nil {
			return err
		}
		if p.SSH.ProxyType != "" {
			if p.SSH.ProxyHost == "" || p.SSH.ProxyPort < 1 || p.SSH.ProxyPort > 65535 {
				return errors.New("proxy host and port are required")
			}
		}
		if p.SSH.ResponsePosition < 0 || p.SSH.ResponsePosition > 20 {
			return errors.New("response position must be between 0 and 20")
		}
		return need(p.Username, "username")
	case VMess, VLESS:
		if err := server(); err != nil {
			return err
		}
		return need(p.UUID, "UUID")
	case Trojan, Hysteria2:
		if err := server(); err != nil {
			return err
		}
		return need(p.Password, "password")
	case Shadowsocks, SSR:
		if err := server(); err != nil {
			return err
		}
		return need(p.Method, "encryption method")
	case Socks, HTTP:
		return server()
	case WireGuard:
		if err := server(); err != nil {
			return err
		}
		if p.WG == nil {
			return errors.New("WireGuard keys are required")
		}
		return errors.Join(need(p.WG.PrivateKey, "private key"), need(p.WG.PublicKey, "peer public key"))
	case DNSTT:
		return dns()
	case OpenVPN:
		if p.OpenVPN == nil {
			return errors.New("OpenVPN configuration is required")
		}
		return need(p.OpenVPN.Config, "OpenVPN configuration")
	case XrayJSON:
		if !json.Valid([]byte(p.JSON)) {
			var v any
			return fmt.Errorf("invalid JSON: %w", json.Unmarshal([]byte(p.JSON), &v))
		}
		return nil
	case "":
		return errors.New("profile has no type")
	}
	return fmt.Errorf("unsupported profile type %q", p.Type)
}

// Label is the short description shown on a profile card, e.g. "VMESS + WS + TLS".
func (p *Profile) Label() string {
	parts := []string{map[string]string{Shadowsocks: "SS", XrayJSON: "XRAY JSON", DNSTT: "DNSTT"}[p.Type]}
	if parts[0] == "" {
		parts[0] = strings.ToUpper(p.Type)
	}
	switch p.Type {
	case VMess, VLESS, Trojan, Shadowsocks, Socks, HTTP:
		if s := p.Stream; s != nil {
			if s.Network != "" {
				parts = append(parts, strings.ToUpper(s.Network))
			} else {
				parts = append(parts, "TCP")
			}
			if s.Security != "" && s.Security != "none" {
				parts = append(parts, strings.ToUpper(s.Security))
			}
		}
	case SSH:
		if o := p.SSH; o != nil {
			if o.SlowDNS {
				parts = append(parts, "SLOWDNS")
			}
			if o.ProxyType != "" {
				parts = append(parts, "PROXY")
			}
			if o.TLS {
				parts = append(parts, "TLS")
			}
			if o.Payload != "" {
				parts = append(parts, "PAYLOAD")
			}
		}
	}
	return strings.Join(parts, " + ")
}
