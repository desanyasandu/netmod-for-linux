package outbound

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	jsonconf "github.com/xtls/xray-core/infra/conf/serial"

	"netmod/core/internal/inbound"
	"netmod/core/internal/profile"
)

var testLog = func() string {
	if v := os.Getenv("XLOG"); v != "" {
		return v
	}
	return "none"
}()

const testUUID = "b831381d-6324-4d53-ad4f-8cda48b30811"

func freePort(network string) int {
	if network == "udp" {
		pc := must(net.ListenPacket("udp", "127.0.0.1:0"))
		defer pc.Close()
		return portOf(pc.LocalAddr())
	}
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	defer ln.Close()
	return portOf(ln.Addr())
}

func xrayServer(t *testing.T, in obj, out ...any) {
	t.Helper()
	out = append(out, obj{"protocol": "freedom"})
	b := must(json.Marshal(obj{"log": obj{"loglevel": testLog}, "inbounds": []any{in}, "outbounds": out}))
	jc, err := jsonconf.DecodeJSONConfig(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	c, err := jc.Build()
	if err != nil {
		t.Fatal(err)
	}
	inst := must(instances.create(c, "server")) // keeps the dialer globals intact
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instances.remove(inst); inst.Close() })
}

func TestXray(t *testing.T) {
	echo, uecho := tcpEcho(t), udpEcho(t)
	cp, kp, _ := selfSigned("srv.test")
	certs := []any{obj{"certificate": strings.Split(strings.TrimSpace(string(cp)), "\n"), "key": strings.Split(strings.TrimSpace(string(kp)), "\n")}}
	tlsIn := func(st obj) obj {
		st["security"] = "tls"
		st["tlsSettings"] = obj{"certificates": certs}
		return st
	}
	h3In := func(st obj) obj {
		st = tlsIn(st)
		st["tlsSettings"].(obj)["alpn"] = []any{"h3"}
		return st
	}
	tlsOut := func(s profile.Stream) *profile.Stream {
		s.Security, s.SNI, s.AllowInsecure = "tls", "srv.test", true
		return &s
	}
	vm := obj{"clients": []any{obj{"id": testUUID}}}
	vl := obj{"clients": []any{obj{"id": testUUID}}, "decryption": "none"}
	vision := obj{"clients": []any{obj{"id": testUUID, "flow": "xtls-rprx-vision"}}, "decryption": "none"}

	priv := must(ecdh.X25519().GenerateKey(rand.Reader))
	b64 := base64.RawURLEncoding.EncodeToString
	// REALITY borrows the handshake of a real TLS site; use a local one.
	_, _, siteCert := selfSigned("site.test")
	site := listen(t)
	go (&http.Server{TLSConfig: tlsServerConfig(siteCert), Handler: http.NotFoundHandler()}).ServeTLS(site, "", "")

	cases := []struct {
		name     string
		protocol string
		settings obj
		stream   obj
		p        profile.Profile
		opt      Options
		udpPort  bool
	}{
		{name: "vmess tcp", protocol: "vmess", settings: vm, p: profile.Profile{Type: "vmess", UUID: testUUID}},
		{name: "vmess tcp http header", protocol: "vmess", settings: vm, stream: obj{"tcpSettings": obj{"header": obj{"type": "http"}}},
			p: profile.Profile{Type: "vmess", UUID: testUUID, Stream: &profile.Stream{HeaderType: "http", Host: "a.test", Path: "/"}}},
		{name: "vmess ws mux", protocol: "vmess", settings: vm, stream: obj{"network": "ws", "wsSettings": obj{"path": "/ws"}},
			p: profile.Profile{Type: "vmess", UUID: testUUID, Stream: &profile.Stream{Network: "ws", Path: "/ws", Host: "cdn.test"}}, opt: Options{Mux: true}},
		{name: "vless ws tls", protocol: "vless", settings: vl, stream: tlsIn(obj{"network": "ws", "wsSettings": obj{"path": "/ws"}}),
			p: profile.Profile{Type: "vless", UUID: testUUID, Stream: tlsOut(profile.Stream{Network: "ws", Path: "/ws"})}},
		{name: "vless ws tls chrome fragment", protocol: "vless", settings: vl, stream: tlsIn(obj{"network": "ws", "wsSettings": obj{"path": "/ws"}}),
			p: profile.Profile{Type: "vless", UUID: testUUID, Stream: tlsOut(profile.Stream{Network: "ws", Path: "/ws", Fingerprint: "chrome"})}, opt: Options{Fragment: true}},
		{name: "vless grpc tls", protocol: "vless", settings: vl, stream: tlsIn(obj{"network": "grpc", "grpcSettings": obj{"serviceName": "svc"}}),
			p: profile.Profile{Type: "vless", UUID: testUUID, Stream: tlsOut(profile.Stream{Network: "grpc", ServiceName: "svc", Mode: "multi"})}},
		{name: "vless httpupgrade", protocol: "vless", settings: vl, stream: obj{"network": "httpupgrade", "httpupgradeSettings": obj{"path": "/up"}},
			p: profile.Profile{Type: "vless", UUID: testUUID, Stream: &profile.Stream{Network: "httpupgrade", Path: "/up"}}},
		{name: "vless xhttp tls", protocol: "vless", settings: vl, stream: tlsIn(obj{"network": "xhttp", "xhttpSettings": obj{"path": "/x"}}),
			p: profile.Profile{Type: "vless", UUID: testUUID, Stream: tlsOut(profile.Stream{Network: "xhttp", Path: "/x", ALPN: "h2", Extra: `{"xPaddingBytes":"100-200"}`})}},
		{name: "vless kcp seed header", protocol: "vless", settings: vl, udpPort: true,
			stream: obj{"network": "kcp", "finalmask": obj{"udp": []any{obj{"type": "header-wechat"}, obj{"type": "mkcp-aes128gcm", "settings": obj{"password": "s33d"}}}}},
			p:      profile.Profile{Type: "vless", UUID: testUUID, Stream: &profile.Stream{Network: "kcp", HeaderType: "wechat-video", Seed: "s33d"}}},
		{name: "vmess kcp plain", protocol: "vmess", settings: vm, udpPort: true, stream: obj{"network": "kcp", "finalmask": obj{"udp": []any{obj{"type": "mkcp-original"}}}},
			p: profile.Profile{Type: "vmess", UUID: testUUID, Stream: &profile.Stream{Network: "kcp"}}},
		{name: "vless vision tls", protocol: "vless", settings: vision, stream: tlsIn(obj{"network": "tcp"}),
			p: profile.Profile{Type: "vless", UUID: testUUID, Flow: "xtls-rprx-vision", Stream: tlsOut(profile.Stream{Fingerprint: "firefox"})}, opt: Options{Mux: true}},
		{name: "vless reality vision", protocol: "vless", settings: vision,
			stream: obj{"network": "tcp", "security": "reality", "realitySettings": obj{"dest": site.Addr().String(), "serverNames": []any{"site.test"}, "privateKey": b64(priv.Bytes()), "shortIds": []any{"0123abcd"}}},
			p: profile.Profile{Type: "vless", UUID: testUUID, Flow: "xtls-rprx-vision",
				Stream: &profile.Stream{Security: "reality", SNI: "site.test", PublicKey: b64(priv.PublicKey().Bytes()), ShortID: "0123abcd"}}},
		{name: "trojan tls", protocol: "trojan", settings: obj{"clients": []any{obj{"password": "pw"}}}, stream: tlsIn(obj{"network": "tcp"}),
			p: profile.Profile{Type: "trojan", Password: "pw", Stream: tlsOut(profile.Stream{})}},
		{name: "shadowsocks aead", protocol: "shadowsocks", settings: obj{"method": "aes-256-gcm", "password": "pw", "network": "tcp,udp"},
			p: profile.Profile{Type: "shadowsocks", Method: "aes-256-gcm", Password: "pw"}},
		{name: "shadowsocks 2022", protocol: "shadowsocks", settings: obj{"method": "2022-blake3-aes-128-gcm", "password": "MDEyMzQ1Njc4OWFiY2RlZg==", "network": "tcp,udp"},
			p: profile.Profile{Type: "shadowsocks", Method: "2022-blake3-aes-128-gcm", Password: "MDEyMzQ1Njc4OWFiY2RlZg=="}},
		{name: "socks", protocol: "socks", settings: obj{"auth": "password", "accounts": []any{obj{"user": "u", "pass": "p"}}, "udp": true},
			p: profile.Profile{Type: "socks", Username: "u", Password: "p"}},
		{name: "http", protocol: "http", settings: obj{"accounts": []any{obj{"user": "u", "pass": "p"}}}, p: profile.Profile{Type: "http", Username: "u", Password: "p"}},
		{name: "hysteria2 obfs", protocol: "hysteria", udpPort: true, settings: obj{"version": 2, "clients": []any{obj{"auth": "pw"}}},
			stream: h3In(obj{"network": "hysteria", "hysteriaSettings": obj{"version": 2}, "finalmask": obj{"udp": []any{obj{"type": "salamander", "settings": obj{"password": "obfs-pw"}}}}}),
			p:      profile.Profile{Type: "hysteria2", Password: "pw", Stream: tlsOut(profile.Stream{}), Hysteria: &profile.HyOpt{ObfsPassword: "obfs-pw", Up: "50 mbps", Down: "100 mbps"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			network := "tcp"
			if c.udpPort {
				network = "udp"
			}
			port := freePort(network)
			in := obj{"listen": "127.0.0.1", "port": port, "protocol": c.protocol, "settings": c.settings}
			if c.stream != nil {
				in["streamSettings"] = c.stream
			}
			xrayServer(t, in)
			p := c.p
			p.Name, p.Server, p.Port = c.name, "127.0.0.1", port
			// Round-trip through the share link as well.
			if l, err := p.Link(); err != nil {
				t.Fatal(err)
			} else if q, err := profile.ParseLink(l); err != nil {
				t.Fatal(err)
			} else {
				p = *q
			}
			o := connectT(t, &p, c.opt)
			checkTCP(t, o, echo)
			if c.protocol != "http" {
				checkUDP(t, o, uecho)
			}
		})
	}
}

func TestXrayWireGuard(t *testing.T) {
	sk, ck := must(ecdh.X25519().GenerateKey(rand.Reader)), must(ecdh.X25519().GenerateKey(rand.Reader))
	std := base64.StdEncoding.EncodeToString
	psk := std([]byte("0123456789abcdef0123456789abcdef"))
	port := freePort("udp")
	xrayServer(t, obj{"listen": "127.0.0.1", "port": port, "protocol": "wireguard", "settings": obj{
		"secretKey": std(sk.Bytes()), "peers": []any{obj{"publicKey": std(ck.PublicKey().Bytes()), "preSharedKey": psk}}, "mtu": 1420}},
		// WireGuard refuses loopback targets, so the server maps every address to it.
		obj{"protocol": "freedom", "settings": obj{"redirect": "127.0.0.1:0"}})
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%d\nPersistentKeepalive = 25\n",
		std(ck.Bytes()), std(sk.PublicKey().Bytes()), psk, port)
	p := must(profile.Import([]byte(conf), "home.conf", ""))[0]
	o := connectT(t, p, Options{})
	_, tp, _ := net.SplitHostPort(tcpEcho(t))
	checkTCP(t, o, "10.99.0.1:"+tp)
	checkUDP(t, o, &net.UDPAddr{IP: net.IPv4(10, 99, 0, 1), Port: udpEcho(t).Port})
}

func TestXrayCustomJSON(t *testing.T) {
	port := freePort("tcp")
	xrayServer(t, obj{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": obj{"udp": true}})
	// The routing rule depends on the inbound tag, which must keep working.
	cfg := fmt.Sprintf(`{"inbounds":[{"tag":"mine","port":1080,"protocol":"socks"}],
	 "outbounds":[{"tag":"dead","protocol":"blackhole"},{"tag":"up","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}],
	 "routing":{"rules":[{"type":"field","inboundTag":["mine"],"outboundTag":"up"}]}}`, port)
	p := must(profile.Import([]byte(cfg), "x.json", ""))[0]
	checkTCP(t, connectT(t, p, Options{}), tcpEcho(t))
	if err := ValidateXray([]byte(`{"outbounds":[{"protocol":"nope"}]}`)); err == nil {
		t.Fatal("bad config accepted")
	}
}

func TestXrayInsecureIsRefusedByDefault(t *testing.T) {
	cp, kp, _ := selfSigned("srv.test")
	port := freePort("tcp")
	xrayServer(t, obj{"listen": "127.0.0.1", "port": port, "protocol": "trojan", "settings": obj{"clients": []any{obj{"password": "pw"}}},
		"streamSettings": obj{"security": "tls", "tlsSettings": obj{"certificates": []any{obj{"certificate": strings.Split(strings.TrimSpace(string(cp)), "\n"), "key": strings.Split(strings.TrimSpace(string(kp)), "\n")}}}}})
	p := &profile.Profile{Type: "trojan", Server: "127.0.0.1", Port: port, Password: "pw", Stream: &profile.Stream{Security: "tls", SNI: "srv.test"}}
	o := connectT(t, p, Options{})
	c := must(o.Dial(t.Context(), tcpEcho(t)))
	c.Write([]byte("hi"))
	if _, err := io.ReadFull(c, make([]byte, 2)); err == nil {
		t.Fatal("a self-signed certificate was accepted")
	}
}

func TestWebSocketCustomRequest(t *testing.T) {
	// The server behind the front only sees a normal WebSocket request.
	port := freePort("tcp")
	xrayServer(t, obj{"listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": obj{"clients": []any{obj{"id": testUUID}}, "decryption": "none"},
		"streamSettings": obj{"network": "ws", "wsSettings": obj{"path": "/"}}})
	_, _, cert := selfSigned("srv.test")
	for _, useTLS := range []bool{false, true} {
		got := make(chan string, 4)
		ln := listen(t)
		serve(ln, func(c net.Conn) {
			if useTLS {
				c = tlsServer(c, cert)
			}
			line := readLine(c)
			got <- line
			up := must(net.Dial("tcp", fmt.Sprint("127.0.0.1:", port)))
			io.WriteString(up, "GET / HTTP/1.1\r\n")
			inbound.Pipe(c, up)
		})
		p := &profile.Profile{Type: "vless", Server: "127.0.0.1", Port: portOf(ln.Addr()), UUID: testUUID, Stream: &profile.Stream{Network: "ws", Path: "CONNECT wss://bug.test/", Host: "srv.test"}}
		if useTLS {
			p.Stream.Security, p.Stream.AllowInsecure, p.Stream.Fingerprint = "tls", true, "chrome"
		}
		checkTCP(t, connectT(t, p, Options{}), tcpEcho(t))
		if l := <-got; l != "CONNECT wss://bug.test/ HTTP/1.1\r\n" {
			t.Fatalf("request line %q", l)
		}
	}
}
