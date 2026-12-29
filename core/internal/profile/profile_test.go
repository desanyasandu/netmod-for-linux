package profile

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

const uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"

func samples() []*Profile {
	tls := func(n string) *Stream {
		return &Stream{Network: n, Host: "h.example", Path: "/p?ed=2048&x=1", Security: "tls", SNI: "s.example", ALPN: "h2,http/1.1", Fingerprint: "chrome", AllowInsecure: true}
	}
	return []*Profile{
		{Name: "vm ws ශ්‍රී #1", Type: VMess, Server: "a.example", Port: 443, UUID: uuid, Method: "auto", Stream: tls("ws")},
		{Name: "vm tcp", Type: VMess, Server: "a.example", Port: 80, UUID: uuid, AlterID: 4, Method: "none", Stream: &Stream{Network: "tcp", HeaderType: "http", Host: "h.example", Path: "/"}},
		{Name: "vl xhttp", Type: VLESS, Server: "2001:db8::1", Port: 443, UUID: uuid, Stream: &Stream{Network: "xhttp", Path: "/x", Mode: "auto", Extra: `{"a":1}`, Security: "tls", SNI: "s"}},
		{Name: "vl reality", Type: VLESS, Server: "b.example", Port: 443, UUID: uuid, Flow: "xtls-rprx-vision", Stream: &Stream{Network: "tcp", Security: "reality", SNI: "s", PublicKey: "pk", ShortID: "ab", SpiderX: "/", Fingerprint: "chrome"}},
		{Name: "vl grpc", Type: VLESS, Server: "b.example", Port: 443, UUID: uuid, Stream: &Stream{Network: "grpc", ServiceName: "svc", Mode: "multi", Authority: "au", Security: "tls", SNI: "s"}},
		{Name: "tr", Type: Trojan, Server: "c.example", Port: 443, Password: "p@s:s/#?", Stream: tls("ws")},
		{Name: "ss", Type: Shadowsocks, Server: "d.example", Port: 8388, Method: "aes-256-gcm", Password: "p@s:s/+="},
		{Name: "ss2022", Type: Shadowsocks, Server: "d.example", Port: 8388, Method: "2022-blake3-aes-128-gcm", Password: "MDEyMzQ1Njc4OWFiY2RlZg=="},
		{Name: "ssr", Type: SSR, Server: "e.example", Port: 99, Method: "aes-256-cfb", Password: "pw+/=", SSR: &SSROpt{Protocol: "auth_aes128_md5", ProtocolParam: "1:x", Obfs: "tls1.2_ticket_auth", ObfsParam: "o.example"}},
		{Name: "so", Type: Socks, Server: "f.example", Port: 1080, Username: "u:1", Password: "p@"},
		{Name: "ht", Type: HTTP, Server: "f.example", Port: 8080, Username: "u", Password: "p"},
		{Name: "hy", Type: Hysteria2, Server: "g.example", Port: 443, Password: "a:b", Stream: &Stream{Security: "tls", SNI: "s"}, Hysteria: &HyOpt{ObfsPassword: "obfs"}},
		{Name: "wg", Type: WireGuard, Server: "h.example", Port: 51820, WG: &WGOpt{PrivateKey: "priv+/=", PublicKey: "pub+/=", PresharedKey: "psk=", Address: "10.0.0.2/32,fd00::2/128", MTU: 1280, KeepAlive: 25, Reserved: "1,2,3"}},
		{Name: "ssh", Type: SSH, Server: "i.example", Port: 22, Username: "u", Password: "p@ :/", SSH: &SSHOpt{Payload: "GET / HTTP/1.1[crlf]Host: [host][crlf][crlf]", ProxyType: "http", ProxyHost: "px", ProxyPort: 8080, TLS: true, SNI: "s"}},
		{Name: "dt", Type: DNSTT, DNSTT: &DNSTTOpt{Resolver: "1.1.1.1:53", NameServer: "t.example", PublicKey: strings.Repeat("ab", 32)}},
	}
}

func TestLinksRoundTrip(t *testing.T) {
	for _, p := range samples() {
		l, err := p.Link()
		if err != nil {
			t.Errorf("%s: %v", p.Name, err)
			continue
		}
		q, err := ParseLink(l)
		if err != nil {
			t.Errorf("%s: %s: %v", p.Name, l, err)
			continue
		}
		if err := q.Validate(); err != nil {
			t.Errorf("%s: %v", p.Name, err)
		}
		// Defaults may be filled in, so compare what matters: a second trip is stable
		// and nothing that was set is lost.
		l2, _ := q.Link()
		q2, _ := ParseLink(l2)
		if !reflect.DeepEqual(q, q2) {
			t.Errorf("%s: unstable\n%+v\n%+v", p.Name, q, q2)
		}
		lost(t, p.Name, reflect.ValueOf(*p), reflect.ValueOf(*q))
	}
}

func lost(t *testing.T, at string, a, b reflect.Value) {
	for i := 0; i < a.NumField(); i++ {
		n := at + "." + a.Type().Field(i).Name
		x, y := a.Field(i), b.Field(i)
		if x.IsZero() {
			continue
		}
		if x.Kind() == reflect.Pointer {
			if y.IsNil() {
				t.Errorf("%s lost", n)
			} else {
				lost(t, n, x.Elem(), y.Elem())
			}
		} else if !reflect.DeepEqual(x.Interface(), y.Interface()) {
			t.Errorf("%s: %v became %v", n, x, y)
		}
	}
}

func TestForeignLinks(t *testing.T) {
	for l, want := range map[string]string{
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pw@1.2.3.4:80")) + "#old":                                                      "aes-128-gcm pw 1.2.3.4:80 old",
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:pw")) + "@1.2.3.4:80#new%20one":                                             "aes-128-gcm pw 1.2.3.4:80 new one",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"v":2,"ps":"n","add":"x","port":443,"id":"`+uuid+`","aid":0,"net":"ws","tls":"tls"}`)): "  x:443 n",
	} {
		p, err := ParseLink(l)
		if err != nil {
			t.Errorf("%s: %v", l, err)
		} else if got := p.Method + " " + p.Password + " " + p.Addr() + " " + p.Name; got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	for _, l := range []string{"", "vmess://", "vmess://!!!", "ss://", "ssr://zzz", "foo://x", "vless://x", "trojan://@:0", "http://", "vless://" + uuid + "@h:99999"} {
		if ps, err := Import([]byte(l), "", ""); err == nil {
			t.Errorf("%q accepted: %+v", l, ps[0])
		}
	}
}

func TestFiles(t *testing.T) {
	ps := samples()
	for _, o := range []ExportOptions{{}, {Password: "secret"}, {Password: "secret", Lock: true, Note: "hello", Expires: time.Now().Format(time.DateOnly)}} {
		b, err := Export(ps, o)
		if err != nil {
			t.Fatal(err)
		}
		if o.Password != "" {
			if strings.Contains(string(b), "a.example") {
				t.Error("details are readable")
			}
			if _, err := Import(b, "x", ""); !errors.Is(err, ErrPassword) {
				t.Error(err)
			}
			if _, err := Import(b, "x", "wrong"); !errors.Is(err, ErrPassword) {
				t.Error(err)
			}
		}
		got, err := Import(b, "x.nmx", o.Password)
		if err != nil || len(got) != len(ps) {
			t.Fatal(len(got), err)
		}
		if got[0].Locked != o.Lock || got[0].Note != o.Note || got[0].Server != "a.example" {
			t.Errorf("%+v", got[0])
		}
		if o.Lock {
			if _, err := Export(got, ExportOptions{}); err == nil {
				t.Error("a locked profile was exported")
			}
			if _, err := got[0].Link(); err == nil {
				t.Error("a locked profile gave away its link")
			}
		}
	}
	if _, err := Export(ps, ExportOptions{Lock: true}); err == nil {
		t.Error("lock without password")
	}
	b, _ := Export(ps[:1], ExportOptions{Expires: "2020-01-01"})
	if _, err := Import(b, "", ""); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Error(err)
	}
	p := &Profile{Expires: "2026-05-10"}
	day := func(s string) time.Time { v, _ := time.ParseInLocation("2006-01-02 15:04", s, time.Local); return v }
	if p.Expired(day("2026-05-10 23:59")) || !p.Expired(day("2026-05-11 00:00")) {
		t.Error("the last day must still be valid")
	}
}

func TestImportFormats(t *testing.T) {
	links := samples()
	var ls []string
	for _, p := range links {
		l, _ := p.Link()
		ls = append(ls, l)
	}
	for _, text := range []string{strings.Join(ls, "\r\n"), SubscriptionText(ls), "\ufeff# comment\n" + strings.Join(ls, "\nnot a link\n")} {
		if ps, err := Import([]byte(text), "", ""); err != nil || len(ps) != len(links) {
			t.Errorf("%d of %d links, %v", len(ps), len(links), err)
		}
	}
	wg := links[12].WGConf()
	if ps, err := Import([]byte(wg), "home.conf", ""); err != nil || ps[0].Name != "home" || ps[0].WG.PublicKey != "pub+/=" || ps[0].WG.MTU != 1280 {
		t.Error(err)
	}
	if ps, err := Import([]byte("client\nproto tcp\nremote o.example 443\n<ca>\n</ca>\n"), "vpn.ovpn", ""); err != nil || ps[0].Addr() != "o.example:443" {
		t.Error(err)
	}
	if ps, err := Import([]byte(`{"remarks":"mine","outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"z.example","port":8443}]}}]}`), "", ""); err != nil || ps[0].Addr() != "z.example:8443" || ps[0].Name != "mine" {
		t.Error(err)
	}
	if _, err := Import([]byte{0x01, 0x9f, 0x02}, "x.nm", ""); !errors.Is(err, ErrProprietary) {
		t.Error(err)
	}
	for _, bad := range []string{"{", "{}", "[", `{"format":"netmod-linux","version":9}`, `{"format":"netmod-linux","version":1,"profiles":[null]}`} {
		if _, err := Import([]byte(bad), "", ""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
