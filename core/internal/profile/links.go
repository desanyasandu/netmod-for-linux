package profile

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ErrProprietary is returned for configs that only NetMod itself can open.
var ErrProprietary = errors.New("this is an encrypted NetMod config; its creator locked it to the official app, so it cannot be imported here")

func b64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.NewReplacer("-", "+", "_", "/", "\n", "", "\r", "", " ", "").Replace(s), "=")
	return base64.RawStdEncoding.DecodeString(s)
}

func b64s(s string) string {
	b, err := b64(s)
	if err != nil {
		return ""
	}
	return string(b)
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// ParseLink parses one share link.
func ParseLink(link string) (*Profile, error) {
	link = strings.TrimSpace(link)
	scheme, rest, ok := strings.Cut(link, "://")
	if !ok {
		return nil, errors.New("not a config link")
	}
	var (
		p   *Profile
		err error
	)
	switch strings.ToLower(scheme) {
	case "vmess":
		p, err = parseVMess(link, rest)
	case "vless", "trojan", "trojan-go", "hysteria2", "hy2", "socks", "socks5", "http-proxy", "https-proxy", "ssh", "dnstt", "wireguard", "wg":
		p, err = parseURL(link)
	case "ss":
		p, err = parseSS(link, rest)
	case "ssr":
		p, err = parseSSR(rest)
	default:
		if strings.HasPrefix(strings.ToLower(scheme), "nm-") {
			return nil, ErrProprietary
		}
		return nil, fmt.Errorf("unsupported link type %q", scheme)
	}
	if err != nil {
		return nil, fmt.Errorf("%s link: %w", scheme, err)
	}
	if p.Name == "" {
		p.Name = p.Server
	}
	return p, p.Validate()
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

func truthy(s string) bool { s = strings.ToLower(s); return s == "1" || s == "true" }

func parseVMess(link, rest string) (*Profile, error) {
	body, _, _ := strings.Cut(rest, "#")
	raw, err := b64(body)
	if err != nil {
		if strings.Contains(rest, "@") {
			return parseURL(link) // vmess://uuid@host:port?...
		}
		return nil, errors.New("invalid Base64 data")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New("invalid data")
	}
	port, _ := strconv.Atoi(str(m["port"]))
	aid, _ := strconv.Atoi(str(m["aid"]))
	p := &Profile{Type: VMess, Name: str(m["ps"]), Server: str(m["add"]), Port: port, UUID: str(m["id"]), AlterID: aid, Method: str(m["scy"])}
	s := &Stream{Network: normNet(str(m["net"])), Host: str(m["host"]), Path: str(m["path"]), SNI: str(m["sni"]), ALPN: str(m["alpn"]), Fingerprint: str(m["fp"])}
	s.AllowInsecure = truthy(str(m["allowInsecure"])) || truthy(str(m["insecure"]))
	if t := str(m["tls"]); t != "" && t != "none" {
		s.Security = t
	}
	kind := str(m["type"])
	switch s.Network {
	case "grpc":
		s.ServiceName, s.Path, s.Mode, s.Authority, s.Host = s.Path, "", kind, s.Host, ""
	case "kcp":
		s.Seed, s.Path, s.HeaderType = s.Path, "", kind
	case "xhttp":
		s.Mode = kind
	default:
		s.HeaderType = kind
	}
	if s.HeaderType == "none" {
		s.HeaderType = ""
	}
	p.Stream = s
	return p, nil
}

func normNet(n string) string {
	switch n = strings.ToLower(n); n {
	case "", "raw":
		return "tcp"
	case "splithttp":
		return "xhttp"
	case "mkcp":
		return "kcp"
	case "websocket":
		return "ws"
	}
	return n
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func parseURL(link string) (*Profile, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, errors.New("malformed link")
	}
	q := u.Query()
	first := func(keys ...string) string {
		for _, k := range keys {
			if v := q.Get(k); v != "" {
				return v
			}
		}
		return ""
	}
	p := &Profile{Name: u.Fragment, Server: u.Hostname(), Port: atoi(u.Port())}
	user := u.User.Username()
	pass, hasPass := u.User.Password()

	stream := func(defSecurity string) *Stream {
		s := &Stream{
			Network: normNet(q.Get("type")), HeaderType: q.Get("headerType"), Host: q.Get("host"), Path: q.Get("path"),
			ServiceName: q.Get("serviceName"), Authority: q.Get("authority"), Mode: q.Get("mode"), Extra: q.Get("extra"), Seed: q.Get("seed"),
			Security: q.Get("security"), SNI: first("sni", "peer"), ALPN: q.Get("alpn"), Fingerprint: q.Get("fp"),
			AllowInsecure: truthy(first("allowInsecure", "insecure")),
			PublicKey:     q.Get("pbk"), ShortID: q.Get("sid"), SpiderX: q.Get("spx"), PinnedCert: q.Get("pcs"), ECH: q.Get("ech"),
		}
		if s.Security == "" {
			s.Security = defSecurity
		}
		if s.Security == "none" {
			s.Security = ""
		}
		if s.HeaderType == "none" {
			s.HeaderType = ""
		}
		return s
	}

	switch strings.ToLower(u.Scheme) {
	case "vmess":
		p.Type, p.UUID, p.Method, p.Stream = VMess, user, q.Get("encryption"), stream("")
	case "vless":
		p.Type, p.UUID, p.Flow, p.Stream = VLESS, user, q.Get("flow"), stream("")
		if p.Encryption = q.Get("encryption"); p.Encryption == "none" {
			p.Encryption = ""
		}
	case "trojan", "trojan-go":
		p.Type, p.Password, p.Flow, p.Stream = Trojan, user, q.Get("flow"), stream("tls")
		if hasPass {
			p.Password += ":" + pass
		}
		if p.Port == 0 {
			p.Port = 443
		}
	case "hysteria2", "hy2":
		p.Type, p.Password = Hysteria2, user
		if hasPass {
			p.Password += ":" + pass
		}
		if p.Port == 0 {
			p.Port = 443
		}
		p.Stream = &Stream{Security: "tls", SNI: first("sni", "peer"), AllowInsecure: truthy(first("insecure", "allowInsecure")), ALPN: q.Get("alpn"), PinnedCert: q.Get("pinSHA256")}
		p.Hysteria = &HyOpt{ObfsPassword: q.Get("obfs-password"), Ports: q.Get("mport"), Up: q.Get("up"), Down: q.Get("down")}
	case "socks", "socks5", "http-proxy", "https-proxy":
		p.Type = Socks
		if strings.HasPrefix(u.Scheme, "http") {
			p.Type = HTTP
		}
		if user != "" && !hasPass { // v2rayN writes base64(user:pass)
			if a, b, ok := strings.Cut(b64s(user), ":"); ok {
				user, pass = a, b
			}
		}
		p.Username, p.Password = user, pass
		def := ""
		if u.Scheme == "https-proxy" {
			def = "tls"
		}
		if s := stream(def); s.Security != "" || s.Network != "tcp" {
			p.Stream = s
		}
	case "wireguard", "wg":
		p.Type = WireGuard
		if p.Port == 0 {
			p.Port = 51820
		}
		p.WG = &WGOpt{PrivateKey: user, PublicKey: first("publickey", "publicKey", "pk"), PresharedKey: first("presharedkey", "preSharedKey", "psk"),
			Address: first("address", "ip"), Reserved: q.Get("reserved"), AllowedIPs: first("allowedips", "allowedIPs"),
			MTU: atoi(q.Get("mtu")), KeepAlive: atoi(first("keepalive", "keepAlive"))}
		// '+' in a Base64 key turns into a space when it was not escaped.
		p.WG.PublicKey = strings.ReplaceAll(p.WG.PublicKey, " ", "+")
		p.WG.PresharedKey = strings.ReplaceAll(p.WG.PresharedKey, " ", "+")
	case "ssh":
		p.Type, p.Username, p.Password = SSH, user, pass
		if p.Port == 0 {
			p.Port = 22
		}
		o := &SSHOpt{
			PrivateKey: b64s(q.Get("key")), Passphrase: q.Get("passphrase"), Payload: q.Get("payload"), UserAgent: q.Get("ua"),
			ResponseReplacer: q.Get("replacer"), ResponsePosition: atoi(q.Get("position")),
			ProxyType: q.Get("proxyType"), ProxyHost: q.Get("proxyHost"), ProxyPort: atoi(q.Get("proxyPort")), ProxyUser: q.Get("proxyUser"), ProxyPass: q.Get("proxyPass"),
			TLS: truthy(q.Get("tls")), SNI: q.Get("sni"), TLSVersion: q.Get("tlsVersion"), Fingerprint: q.Get("fp"),
			UDPGW: q.Get("udpgw"),
		}
		p.SSH = o
		if ns := q.Get("ns"); ns != "" {
			o.SlowDNS = true
			p.DNSTT = &DNSTTOpt{Resolver: q.Get("dns"), NameServer: ns, PublicKey: q.Get("pubkey"), UTLS: q.Get("utls")}
		}
	case "dnstt":
		p.Type, p.Username, p.Password = DNSTT, user, pass
		p.DNSTT = &DNSTTOpt{Resolver: q.Get("dns"), NameServer: u.Hostname(), PublicKey: q.Get("pubkey"), UTLS: q.Get("utls")}
	}
	if s := p.Stream; s != nil && s.Network == "kcp" && s.Seed == "" {
		s.Seed, s.Path = s.Path, ""
	}
	return p, nil
}

func parseSS(link, rest string) (*Profile, error) {
	body, frag, _ := strings.Cut(rest, "#")
	name, _ := url.PathUnescape(frag)
	main, query, _ := strings.Cut(body, "?")
	main = strings.TrimSuffix(main, "/")
	if !strings.Contains(main, "@") { // legacy: base64(method:password@host:port)
		if main = b64s(main); main == "" {
			return nil, errors.New("invalid Base64 data")
		}
	}
	at := strings.LastIndex(main, "@")
	if at < 0 {
		return nil, errors.New("missing server address")
	}
	cred, addr := main[:at], main[at+1:]
	method, password, ok := strings.Cut(cred, ":")
	if ok {
		if m, err := url.PathUnescape(method); err == nil {
			method = m
		}
		if pw, err := url.PathUnescape(password); err == nil && strings.Contains(link, "@") {
			password = pw
		}
	} else {
		if c, err := url.PathUnescape(cred); err == nil {
			cred = c
		}
		if method, password, ok = strings.Cut(b64s(cred), ":"); !ok {
			return nil, errors.New("invalid credentials")
		}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.New("invalid server address")
	}
	p := &Profile{Type: Shadowsocks, Name: name, Server: host, Port: atoi(port), Method: strings.ToLower(method), Password: password}
	if q, _ := url.ParseQuery(query); q.Get("plugin") != "" {
		return nil, fmt.Errorf("Shadowsocks plugin %q is not supported", strings.SplitN(q.Get("plugin"), ";", 2)[0])
	} else if q.Get("type") != "" || q.Get("security") != "" {
		s := &Stream{Network: normNet(q.Get("type")), Host: q.Get("host"), Path: q.Get("path"), Security: q.Get("security"), SNI: q.Get("sni"),
			ServiceName: q.Get("serviceName"), Fingerprint: q.Get("fp"), ALPN: q.Get("alpn"), AllowInsecure: truthy(q.Get("allowInsecure"))}
		if s.Security == "none" {
			s.Security = ""
		}
		p.Stream = s
	}
	return p, nil
}

func parseSSR(rest string) (*Profile, error) {
	raw := b64s(rest)
	if raw == "" {
		return nil, errors.New("invalid Base64 data")
	}
	main, query, _ := strings.Cut(raw, "/?")
	f := strings.Split(main, ":")
	if len(f) < 6 {
		return nil, errors.New("missing fields")
	}
	n := len(f)
	host := strings.Join(f[:n-5], ":") // IPv6 addresses contain colons
	q, _ := url.ParseQuery(strings.ReplaceAll(query, "+", "%2B"))
	return &Profile{Type: SSR, Name: b64s(q.Get("remarks")), Server: strings.Trim(host, "[]"), Port: atoi(f[n-5]), Method: f[n-3], Password: b64s(f[n-1]),
		SSR: &SSROpt{Protocol: f[n-4], Obfs: f[n-2], ObfsParam: b64s(q.Get("obfsparam")), ProtocolParam: b64s(q.Get("protoparam"))}}, nil
}

// Link renders the profile as a share link.
func (p *Profile) Link() (string, error) {
	if p.Locked {
		return "", errors.New("this config is locked and cannot be shared as a link")
	}
	q := url.Values{}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	setInt := func(k string, v int) {
		if v != 0 {
			q.Set(k, strconv.Itoa(v))
		}
	}
	setBool := func(k string, v bool) {
		if v {
			q.Set(k, "1")
		}
	}
	host := p.Addr()
	build := func(scheme string, user *url.Userinfo) string {
		u := url.URL{Scheme: scheme, User: user, Host: host, RawQuery: strings.ReplaceAll(q.Encode(), "+", "%20"), Fragment: p.Name}
		return u.String()
	}
	stream := func() {
		s := p.Stream
		if s == nil {
			return
		}
		net := s.Network
		if net == "" {
			net = "tcp"
		}
		sec := s.Security
		if sec == "" {
			sec = "none"
		}
		set("type", net)
		set("security", sec)
		set("headerType", s.HeaderType)
		set("host", s.Host)
		set("path", s.Path)
		set("serviceName", s.ServiceName)
		set("authority", s.Authority)
		set("mode", s.Mode)
		set("extra", s.Extra)
		set("seed", s.Seed)
		set("sni", s.SNI)
		set("alpn", s.ALPN)
		set("fp", s.Fingerprint)
		setBool("allowInsecure", s.AllowInsecure)
		set("pbk", s.PublicKey)
		set("sid", s.ShortID)
		set("spx", s.SpiderX)
		set("pcs", s.PinnedCert)
		set("ech", s.ECH)
	}

	switch p.Type {
	case VMess:
		s := p.Stream
		if s == nil {
			s = &Stream{}
		}
		m := map[string]string{"v": "2", "ps": p.Name, "add": p.Server, "port": strconv.Itoa(p.Port), "id": p.UUID, "aid": strconv.Itoa(p.AlterID),
			"scy": p.Method, "net": normNet(s.Network), "type": s.HeaderType, "host": s.Host, "path": s.Path, "tls": s.Security, "sni": s.SNI, "alpn": s.ALPN, "fp": s.Fingerprint}
		switch m["net"] {
		case "grpc":
			m["path"], m["type"], m["host"] = s.ServiceName, s.Mode, s.Authority
		case "kcp":
			m["path"] = s.Seed
		case "xhttp":
			m["type"] = s.Mode
		}
		if s.AllowInsecure {
			m["allowInsecure"] = "1"
		}
		j, err := json.Marshal(m)
		if err != nil {
			return "", err
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(j), nil
	case VLESS:
		set("encryption", p.Encryption)
		if p.Encryption == "" {
			set("encryption", "none")
		}
		set("flow", p.Flow)
		stream()
		return build("vless", url.User(p.UUID)), nil
	case Trojan:
		set("flow", p.Flow)
		stream()
		return build("trojan", url.User(p.Password)), nil
	case Hysteria2:
		if s := p.Stream; s != nil {
			set("sni", s.SNI)
			set("alpn", s.ALPN)
			set("pinSHA256", s.PinnedCert)
			setBool("insecure", s.AllowInsecure)
		}
		if h := p.Hysteria; h != nil {
			if h.ObfsPassword != "" {
				set("obfs", "salamander")
				set("obfs-password", h.ObfsPassword)
			}
			set("mport", h.Ports)
			set("up", h.Up)
			set("down", h.Down)
		}
		return build("hysteria2", url.User(p.Password)), nil
	case Shadowsocks:
		stream()
		return build("ss", url.User(b64url(p.Method+":"+p.Password))), nil
	case SSR:
		o := p.SSR
		if o == nil {
			o = &SSROpt{}
		}
		or := func(a, b string) string {
			if a == "" {
				return b
			}
			return a
		}
		s := fmt.Sprintf("%s:%d:%s:%s:%s:%s/?obfsparam=%s&protoparam=%s&remarks=%s", p.Server, p.Port, or(o.Protocol, "origin"), p.Method, or(o.Obfs, "plain"),
			b64url(p.Password), b64url(o.ObfsParam), b64url(o.ProtocolParam), b64url(p.Name))
		return "ssr://" + b64url(s), nil
	case Socks, HTTP:
		stream()
		var user *url.Userinfo
		if p.Username != "" {
			user = url.UserPassword(p.Username, p.Password)
		}
		return build(map[string]string{Socks: "socks", HTTP: "http-proxy"}[p.Type], user), nil
	case WireGuard:
		w := p.WG
		set("publickey", w.PublicKey)
		set("presharedkey", w.PresharedKey)
		set("address", w.Address)
		set("allowedips", w.AllowedIPs)
		set("reserved", w.Reserved)
		setInt("mtu", w.MTU)
		setInt("keepalive", w.KeepAlive)
		return build("wireguard", url.User(w.PrivateKey)), nil
	case SSH:
		if o := p.SSH; o != nil {
			if o.PrivateKey != "" {
				set("key", b64url(o.PrivateKey))
			}
			set("passphrase", o.Passphrase)
			set("payload", o.Payload)
			set("ua", o.UserAgent)
			set("replacer", o.ResponseReplacer)
			setInt("position", o.ResponsePosition)
			set("proxyType", o.ProxyType)
			set("proxyHost", o.ProxyHost)
			setInt("proxyPort", o.ProxyPort)
			set("proxyUser", o.ProxyUser)
			set("proxyPass", o.ProxyPass)
			setBool("tls", o.TLS)
			set("sni", o.SNI)
			set("tlsVersion", o.TLSVersion)
			set("fp", o.Fingerprint)
			set("udpgw", o.UDPGW)
			if o.SlowDNS && p.DNSTT != nil {
				set("dns", p.DNSTT.Resolver)
				set("ns", p.DNSTT.NameServer)
				set("pubkey", p.DNSTT.PublicKey)
				set("utls", p.DNSTT.UTLS)
			}
		}
		return build("ssh", url.UserPassword(p.Username, p.Password)), nil
	case DNSTT:
		host = p.DNSTT.NameServer
		set("dns", p.DNSTT.Resolver)
		set("pubkey", p.DNSTT.PublicKey)
		set("utls", p.DNSTT.UTLS)
		var user *url.Userinfo
		if p.Username != "" {
			user = url.UserPassword(p.Username, p.Password)
		}
		return build("dnstt", user), nil
	}
	return "", errors.New("this type of config has no link format; export it as a file")
}
