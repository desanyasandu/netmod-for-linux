package outbound

import (
	"io"
	"net"
	"strconv"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	sscore "github.com/metacubex/mihomo/transport/shadowsocks/core"
	"github.com/metacubex/mihomo/transport/socks5"

	"netmod/core/internal/profile"
)

// A server for the "origin" protocol with "plain" obfuscation, which is what
// ShadowsocksR and old Shadowsocks stream ciphers share.
func TestSSR(t *testing.T) {
	for _, method := range []string{"aes-256-cfb", "chacha20-ietf", "rc4-md5"} {
		t.Run(method, func(t *testing.T) {
			ciph := must(sscore.PickCipher(method, nil, "pw"))
			ln := listen(t)
			serve(ln, func(c net.Conn) {
				s := ciph.StreamConn(c)
				to, err := socks5.ReadAddr(s, make([]byte, socks5.MaxAddrLen))
				if err != nil {
					return
				}
				up, err := net.Dial("tcp", to.String())
				if err != nil {
					return
				}
				defer up.Close()
				go io.Copy(up, s)
				io.Copy(s, up)
			})
			raw := must(net.ListenPacket("udp", ln.Addr().String()))
			t.Cleanup(func() { raw.Close() })
			pc := ciph.PacketConn(N.NewEnhancePacketConn(raw))
			go func() {
				b := make([]byte, 65535)
				for {
					n, from, err := pc.ReadFrom(b)
					if err != nil {
						return
					}
					to := socks5.SplitAddr(b[:n])
					up, err := net.Dial("udp", to.String())
					if err != nil {
						continue
					}
					up.Write(b[len(to):n])
					r := make([]byte, 65535)
					m, _ := up.Read(r)
					up.Close()
					pc.WriteTo(append(append([]byte{}, to...), r[:m]...), from)
				}
			}()
			p := &profile.Profile{Name: "ssr", Type: "ssr", Server: "127.0.0.1", Port: portOf(ln.Addr()), Password: "pw", Method: method}
			p = must(profile.ParseLink(must(p.Link())))
			o := connectT(t, p, Options{})
			checkTCP(t, o, tcpEcho(t))
			checkUDP(t, o, udpEcho(t))
		})
	}
	// The other variants at least have to be built by the library.
	for _, pr := range []string{"auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"} {
		for _, ob := range []string{"http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"} {
			connectT(t, &profile.Profile{Type: "ssr", Server: "127.0.0.1", Port: 1, Password: "pw", Method: "aes-256-cfb", SSR: &profile.SSROpt{Protocol: pr, Obfs: ob}}, Options{})
		}
	}
}

func TestDNSTTProfile(t *testing.T) {
	socks := freePort("tcp")
	xrayServer(t, obj{"listen": "127.0.0.1", "port": socks, "protocol": "socks", "settings": obj{"auth": "password", "accounts": []any{obj{"user": "u", "pass": "p"}}}})
	addr, pub := dnsttServer(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(socks)))
	p := &profile.Profile{Type: "dnstt", Username: "u", Password: "p", DNSTT: &profile.DNSTTOpt{Resolver: addr, NameServer: "t.example.com", PublicKey: pub}}
	p = must(profile.ParseLink(must(p.Link())))
	o := connectT(t, p, Options{})
	checkTCP(t, o, tcpEcho(t))
	if _, err := o.ListenPacket(t.Context()); err == nil {
		t.Fatal("UDP cannot work over this tunnel")
	}
}
