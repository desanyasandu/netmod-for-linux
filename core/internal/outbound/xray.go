package outbound

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	jsonconf "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
	xtls "github.com/xtls/xray-core/transport/internet/tls"

	"netmod/core/internal/netx"
	"netmod/core/internal/profile"
)

func init() {
	if err := internet.RegisterDialerController(netx.Control); err != nil {
		panic(err)
	}
}

type obj = map[string]any

// xrayLogLevel is quiet unless NETMOD_XRAY_LOG asks for debug output. Xray logs
// every destination, which should not end up in the app's log by default.
func xrayLogLevel() string {
	if v := os.Getenv("NETMOD_XRAY_LOG"); v != "" {
		return v
	}
	return "none"
}

type xrayOutbound struct {
	inst       *core.Instance
	inboundTag string
	sniff      session.SniffingRequest
	relay      io.Closer
}

func connectXray(ctx context.Context, p *profile.Profile, o Options) (Outbound, error) {
	x := &xrayOutbound{inboundTag: "tun-in"}
	var (
		cfg []byte
		err error
	)
	if p.Type == profile.XrayJSON {
		cfg, err = x.prepareCustom([]byte(p.JSON))
	} else {
		q := *p
		if s := q.Stream; s != nil && s.Network == "ws" && customRequest.MatchString(strings.TrimSpace(s.Path)) {
			// Xray cannot change the WebSocket request line, so a local relay
			// owns the TCP and TLS part and rewrites it.
			r, err := newRequestRelay(&q, o)
			if err != nil {
				return nil, err
			}
			x.relay = r
		}
		var m obj
		if m, err = buildXray(&q, o); err == nil {
			cfg, err = json.Marshal(m)
		}
		if o.Sniffing || o.FakeDNS {
			x.sniff = session.SniffingRequest{Enabled: true}
			if o.Sniffing {
				x.sniff.OverrideDestinationForProtocol = []string{"http", "tls", "quic"}
			}
			if o.FakeDNS {
				x.sniff.OverrideDestinationForProtocol = append(x.sniff.OverrideDestinationForProtocol, "fakedns")
			}
		}
	}
	if err != nil {
		x.Close()
		return nil, err
	}
	if x.inst, err = startXray(cfg, o.AllowInsecure || p.Stream != nil && p.Stream.AllowInsecure); err != nil {
		x.Close()
		return nil, err
	}
	o.logf("Xray core %s started: %s", core.Version(), p.Label())
	return x, nil
}

// ValidateXray checks a custom Xray configuration without starting it.
func ValidateXray(data []byte) error {
	x := &xrayOutbound{}
	b, err := x.prepareCustom(data)
	if err != nil {
		return err
	}
	_, err = loadXray(b, false)
	return err
}

// XrayConfig renders a profile as an Xray configuration to edit by hand.
func XrayConfig(p *profile.Profile, o Options) (string, error) {
	switch p.Type {
	case profile.SSH, profile.SSR, profile.DNSTT, profile.OpenVPN:
		return "", errors.New("Xray does not support this type of config")
	case profile.XrayJSON:
		return p.JSON, nil
	}
	m, err := buildXray(p, o)
	if err != nil {
		return "", err
	}
	delete(m, "log")
	b, err := json.MarshalIndent(m, "", "  ")
	return string(b), err
}

func loadXray(cfg []byte, insecure bool) (*core.Config, error) {
	// Xray's JSON loader refuses allowInsecure nowadays although the core still
	// implements it. Take it out of the JSON and set it on the result.
	var tree any
	dec := json.NewDecoder(bytes.NewReader(cfg))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil {
		return nil, err
	}
	insecure = stripInsecure(tree) || insecure
	cfg, err := json.Marshal(tree)
	if err != nil {
		return nil, err
	}
	var jc *conf.Config
	if jc, err = jsonconf.DecodeJSONConfig(bytes.NewReader(cfg)); err != nil {
		return nil, shortErr(err)
	}
	c, err := jc.Build()
	if err != nil {
		return nil, shortErr(err)
	}
	if insecure {
		if err := allowInsecure(c); err != nil {
			return nil, err
		}
	}
	return c, wrapTrojan(c)
}

func startXray(cfg []byte, insecure bool) (*core.Instance, error) {
	c, err := loadXray(cfg, insecure)
	if err != nil {
		return nil, err
	}
	id := instances.newID()
	if err := tagDialerProxies(c, id); err != nil {
		return nil, err
	}
	inst, err := instances.create(c, id)
	if err != nil {
		return nil, shortErr(err)
	}
	if err := inst.Start(); err != nil {
		instances.remove(inst)
		inst.Close()
		return nil, shortErr(err)
	}
	return inst, nil
}

// shortErr trims Xray's "package: a > package: b" chains to the root cause.
func shortErr(err error) error {
	parts := strings.Split(err.Error(), " > ")
	return errors.New("Xray: " + strings.TrimSpace(parts[len(parts)-1]))
}

func stripInsecure(v any) (found bool) {
	switch t := v.(type) {
	case obj:
		if b, ok := t["allowInsecure"]; ok {
			found = b == true
			delete(t, "allowInsecure")
		}
		for _, c := range t {
			found = stripInsecure(c) || found
		}
	case []any:
		for _, c := range t {
			found = stripInsecure(c) || found
		}
	}
	return found
}

func allowInsecure(c *core.Config) error {
	for _, ob := range c.Outbound {
		if ob.SenderSettings == nil {
			continue
		}
		msg, err := ob.SenderSettings.GetInstance()
		if err != nil {
			return err
		}
		sc, ok := msg.(*proxyman.SenderConfig)
		if !ok || sc.StreamSettings == nil {
			continue
		}
		for i, ss := range sc.StreamSettings.SecuritySettings {
			m, err := ss.GetInstance()
			if err != nil {
				return err
			}
			if tc, ok := m.(*xtls.Config); ok {
				tc.AllowInsecure = true
				sc.StreamSettings.SecuritySettings[i] = serial.ToTypedMessage(tc)
			}
		}
		ob.SenderSettings = serial.ToTypedMessage(sc)
	}
	return nil
}

// prepareCustom adapts a user's own Xray JSON. Traffic is handed to the core
// directly, so inbounds are optional; the first one's tag and sniffing
// settings are honoured to keep its routing rules working.
func (x *xrayOutbound) prepareCustom(data []byte) ([]byte, error) {
	var m obj
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if obs, _ := m["outbounds"].([]any); len(obs) == 0 {
		return nil, errors.New("the config has no outbounds")
	}
	if ins, _ := m["inbounds"].([]any); len(ins) > 0 {
		if in, ok := ins[0].(obj); ok {
			if tag, _ := in["tag"].(string); tag != "" {
				x.inboundTag = tag
			}
			if sn, ok := in["sniffing"].(obj); ok && sn["enabled"] == true {
				x.sniff.Enabled = true
				x.sniff.RouteOnly = sn["routeOnly"] == true
				x.sniff.MetadataOnly = sn["metadataOnly"] == true
				if l, ok := sn["destOverride"].([]any); ok {
					for _, v := range l {
						if s, ok := v.(string); ok {
							x.sniff.OverrideDestinationForProtocol = append(x.sniff.OverrideDestinationForProtocol, s)
						}
					}
				}
			}
		}
		delete(m, "inbounds")
	}
	if _, ok := m["log"]; !ok {
		m["log"] = obj{"loglevel": xrayLogLevel()}
	}
	return json.Marshal(m)
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func buildXray(p *profile.Profile, o Options) (obj, error) {
	out := obj{"tag": "proxy"}
	server := strings.Trim(p.Server, "[]")
	switch p.Type {
	case profile.VMess:
		sec := p.Method
		if sec == "" {
			sec = "auto"
		}
		out["protocol"] = "vmess"
		out["settings"] = obj{"vnext": []any{obj{"address": server, "port": p.Port, "users": []any{obj{"id": p.UUID, "alterId": p.AlterID, "security": sec}}}}}
	case profile.VLESS:
		enc := p.Encryption
		if enc == "" {
			enc = "none"
		}
		out["protocol"] = "vless"
		out["settings"] = obj{"vnext": []any{obj{"address": server, "port": p.Port, "users": []any{obj{"id": p.UUID, "encryption": enc, "flow": p.Flow}}}}}
	case profile.Trojan:
		out["protocol"] = "trojan"
		out["settings"] = obj{"servers": []any{obj{"address": server, "port": p.Port, "password": p.Password}}}
	case profile.Shadowsocks:
		out["protocol"] = "shadowsocks"
		out["settings"] = obj{"servers": []any{obj{"address": server, "port": p.Port, "method": p.Method, "password": p.Password}}}
	case profile.Socks, profile.HTTP:
		srv := obj{"address": server, "port": p.Port}
		if p.Username != "" {
			srv["users"] = []any{obj{"user": p.Username, "pass": p.Password}}
		}
		out["protocol"] = p.Type
		out["settings"] = obj{"servers": []any{srv}}
	case profile.Hysteria2:
		out["protocol"] = "hysteria"
		out["settings"] = obj{"version": 2, "address": server, "port": p.Port}
	case profile.WireGuard:
		s, err := wgSettings(p, o)
		if err != nil {
			return nil, err
		}
		out["protocol"] = "wireguard"
		out["settings"] = s
	default:
		return nil, fmt.Errorf("unsupported profile type %q", p.Type)
	}

	stream, err := streamSettings(p, o)
	if err != nil {
		return nil, err
	}
	outbounds := []any{out}

	tcpBased := p.Type != profile.WireGuard && p.Type != profile.Hysteria2 && (p.Stream == nil || p.Stream.Network != "kcp")
	if o.Fragment && tcpBased {
		or := func(v, d string) string {
			if strings.TrimSpace(v) == "" {
				return d
			}
			return v
		}
		stream["sockopt"] = obj{"dialerProxy": "fragment"}
		frag := obj{"packets": or(o.FragmentPackets, "tlshello"), "length": or(o.FragmentLength, "100-200"), "interval": or(o.FragmentInterval, "10-20")}
		outbounds = append(outbounds, obj{"tag": "fragment", "protocol": "freedom", "settings": obj{"fragment": frag}})
	}
	out["streamSettings"] = stream

	// Vision carries its own framing and cannot be multiplexed.
	if o.Mux && tcpBased && !strings.Contains(p.Flow, "vision") {
		conc, xc := o.MuxConcurrency, o.XUDPConcurrency
		if conc == 0 {
			conc = 8
		}
		if xc == 0 {
			xc = 8
		}
		u443 := o.XUDPProxyUDP443
		if u443 == "" {
			u443 = "reject"
		}
		out["mux"] = obj{"enabled": true, "concurrency": conc, "xudpConcurrency": xc, "xudpProxyUDP443": u443}
	}

	outbounds = append(outbounds, obj{"tag": "direct", "protocol": "freedom"}, obj{"tag": "block", "protocol": "blackhole"})
	var rules []any
	cfg := obj{"log": obj{"loglevel": xrayLogLevel()}}
	if o.FakeDNS {
		outbounds = append(outbounds, obj{"tag": "dns-out", "protocol": "dns"})
		rules = append(rules, obj{"type": "field", "inboundTag": []any{"tun-in"}, "port": "53", "outboundTag": "dns-out"})
		cfg["dns"] = obj{"servers": []any{"fakedns"}}
		cfg["fakedns"] = []any{obj{"ipPool": "198.18.0.0/16", "poolSize": 65535}}
	}
	if o.BypassLAN {
		rules = append(rules, obj{"type": "field", "ip": []any{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"}, "outboundTag": "direct"})
	}
	if rules != nil {
		cfg["routing"] = obj{"domainStrategy": "AsIs", "rules": rules}
	}
	cfg["outbounds"] = outbounds
	return cfg, nil
}

func wgSettings(p *profile.Profile, o Options) (obj, error) {
	w := p.WG
	peer := obj{"publicKey": w.PublicKey, "endpoint": p.Addr()}
	if w.PresharedKey != "" {
		peer["preSharedKey"] = w.PresharedKey
	}
	if w.KeepAlive > 0 {
		peer["keepAlive"] = w.KeepAlive
	}
	if a := splitList(w.AllowedIPs); len(a) > 0 {
		peer["allowedIPs"] = a
	}
	addrs := splitList(w.Address)
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	s := obj{"secretKey": w.PrivateKey, "address": addrs, "peers": []any{peer}, "noKernelTun": true, "domainStrategy": "ForceIP"}
	if !o.IPv6 {
		s["domainStrategy"] = "ForceIPv4v6"
	}
	if w.MTU > 0 {
		s["mtu"] = w.MTU
	}
	if r := splitList(w.Reserved); len(r) > 0 {
		var b []int
		for _, v := range r {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 255 {
				return nil, errors.New("reserved must be three numbers from 0 to 255")
			}
			b = append(b, n)
		}
		s["reserved"] = b
	}
	return s, nil
}

func streamSettings(p *profile.Profile, o Options) (obj, error) {
	s := p.Stream
	if s == nil {
		s = &profile.Stream{}
	}
	network := s.Network
	if network == "" {
		network = "tcp"
	}
	st := obj{"network": network}
	put := func(m obj, k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	if p.Type == profile.Hysteria2 {
		h := p.Hysteria
		if h == nil {
			h = &profile.HyOpt{}
		}
		st["network"] = "hysteria"
		st["hysteriaSettings"] = obj{"version": 2, "auth": p.Password}
		mask := obj{}
		if h.ObfsPassword != "" {
			mask["udp"] = []any{obj{"type": "salamander", "settings": obj{"password": h.ObfsPassword}}}
		}
		quic := obj{}
		put(quic, "brutalUp", h.Up)
		put(quic, "brutalDown", h.Down)
		if h.Ports != "" {
			quic["udpHop"] = obj{"ports": h.Ports, "interval": 30}
		}
		if len(quic) > 0 {
			mask["quicParams"] = quic
		}
		if len(mask) > 0 {
			st["finalmask"] = mask
		}
	}
	switch network {
	case "tcp":
		if s.HeaderType == "http" {
			path := splitList(s.Path)
			if len(path) == 0 {
				path = []string{"/"}
			}
			req := obj{"path": path}
			if h := splitList(s.Host); len(h) > 0 {
				req["headers"] = obj{"Host": h}
			}
			st["tcpSettings"] = obj{"header": obj{"type": "http", "request": req}}
		}
	case "ws":
		w := obj{"path": s.Path}
		put(w, "host", s.Host)
		st["wsSettings"] = w
	case "httpupgrade":
		w := obj{"path": s.Path}
		put(w, "host", s.Host)
		st["httpupgradeSettings"] = w
	case "xhttp":
		w := obj{"path": s.Path}
		put(w, "host", s.Host)
		put(w, "mode", s.Mode)
		if x := strings.TrimSpace(s.Extra); x != "" {
			if !json.Valid([]byte(x)) {
				return nil, errors.New("XHTTP extra settings are not valid JSON")
			}
			w["extra"] = json.RawMessage(x)
		}
		st["xhttpSettings"] = w
	case "grpc":
		w := obj{"serviceName": s.ServiceName, "multiMode": s.Mode == "multi"}
		put(w, "authority", s.Authority)
		st["grpcSettings"] = w
	case "kcp":
		// Older versions had header and seed in kcpSettings.
		var udp []any
		if h := s.HeaderType; h != "" && h != "none" {
			if h == "wechat-video" {
				h = "wechat"
			}
			udp = append(udp, obj{"type": "header-" + h})
		}
		if s.Seed != "" {
			udp = append(udp, obj{"type": "mkcp-aes128gcm", "settings": obj{"password": s.Seed}})
		} else {
			udp = append(udp, obj{"type": "mkcp-original"})
		}
		st["kcpSettings"] = obj{}
		st["finalmask"] = obj{"udp": udp}
	default:
		return nil, fmt.Errorf("unsupported transport %q", network)
	}

	fp := s.Fingerprint
	if fp == "" {
		fp = o.TLSFingerprint
	}
	if fp == "none" {
		fp = ""
	}
	sni := s.SNI
	switch s.Security {
	case "", "none":
	case "tls":
		if sni == "" && s.Host != "" && network != "tcp" {
			sni = s.Host
		}
		if sni == "" {
			sni = strings.Trim(p.Server, "[]")
		}
		t := obj{"serverName": sni}
		if fp == "" {
			fp = "unsafe" // Go's own TLS stack
		}
		t["fingerprint"] = fp
		if a := splitList(s.ALPN); len(a) > 0 {
			t["alpn"] = a
		} else if p.Type == profile.Hysteria2 {
			t["alpn"] = []string{"h3"} // QUIC refuses to run without one
		}
		put(t, "pinnedPeerCertSha256", s.PinnedCert)
		put(t, "echConfigList", s.ECH)
		st["security"], st["tlsSettings"] = "tls", t
	case "reality":
		if fp == "" || fp == "unsafe" {
			fp = "chrome" // REALITY requires a browser fingerprint
		}
		r := obj{"serverName": sni, "publicKey": s.PublicKey, "shortId": s.ShortID, "fingerprint": fp}
		put(r, "spiderX", s.SpiderX)
		st["security"], st["realitySettings"] = "reality", r
	default:
		return nil, fmt.Errorf("unsupported security %q", s.Security)
	}
	return st, nil
}

func (x *xrayOutbound) context(ctx context.Context) context.Context {
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: x.inboundTag, Source: xnet.TCPDestination(xnet.LocalHostIP, 1), CanSpliceCopy: 3})
	return session.ContextWithContent(ctx, &session.Content{SniffingRequest: x.sniff})
}

func (x *xrayOutbound) Dial(ctx context.Context, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	pn, err := xnet.PortFromString(port)
	if err != nil {
		return nil, err
	}
	// The connection must outlive a dial timeout in ctx.
	return core.Dial(x.context(context.WithoutCancel(ctx)), x.inst, xnet.TCPDestination(xnet.ParseAddress(host), pn))
}

func (x *xrayOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	pc, err := core.DialUDP(x.context(context.WithoutCancel(ctx)), x.inst)
	if err != nil {
		return nil, err
	}
	return withDeadline(pc), nil
}

func (x *xrayOutbound) Done() <-chan struct{} { return nil }

func (x *xrayOutbound) Close() error {
	if x.inst != nil {
		instances.remove(x.inst)
		x.inst.Close()
	}
	if x.relay != nil {
		x.relay.Close()
	}
	return nil
}

// withDeadline adds read deadlines to Xray's packet connection, which ignores
// them; without that idle UDP sessions would never be cleaned up.
func withDeadline(pc net.PacketConn) net.PacketConn {
	d := &pumpConn{pc: pc, in: make(chan udpgwPacket, 64), done: make(chan struct{})}
	go d.pump()
	return d
}

// customRequest matches paths such as "CONNECT wss://host/".
var customRequest = regexp.MustCompile(`^[A-Z]{3,10} +\S+$`)

type requestRelay struct {
	ln net.Listener
}

// newRequestRelay starts the relay and points p at it.
func newRequestRelay(p *profile.Profile, o Options) (*requestRelay, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := *p.Stream
	server, port := p.Server, p.Port
	line := strings.TrimSpace(s.Path) + " HTTP/1.1\r\n"
	useTLS := s.Security == "tls"
	sni := s.SNI
	if sni == "" {
		sni = s.Host
	}
	if sni == "" {
		sni = server
	}
	if s.Host == "" {
		s.Host = sni
	}
	verify := !s.AllowInsecure && !o.AllowInsecure
	fp := s.Fingerprint
	if fp == "" {
		fp = o.TLSFingerprint
	}
	r := &requestRelay{ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				up, err := netx.Dial(ctx, "tcp", net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port)))
				if err != nil {
					o.logf("WebSocket: %v", err)
					return
				}
				defer up.Close()
				if useTLS {
					if up, err = relayTLS(ctx, up, sni, fp, verify); err != nil {
						o.logf("WebSocket TLS: %v", err)
						return
					}
				}
				rewriteAndPipe(c, up, line)
			}()
		}
	}()
	s.Security, s.Path = "", "/"
	p.Stream = &s
	p.Server, p.Port = "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
	return r, nil
}

func (r *requestRelay) Close() error { return r.ln.Close() }
