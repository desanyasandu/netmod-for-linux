package rpc

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"

	"netmod/core/internal/tools"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type obj = map[string]any

// client drives the core the way the user interface does.
type client struct {
	t      *testing.T
	in     io.WriteCloser
	mu     sync.Mutex
	id     int64
	wait   map[int64]chan reply
	events chan event
	done   chan struct{}
}

type reply struct {
	ID     int64
	Result json.RawMessage
	Error  *rpcError
}

type event struct {
	Event string
	Data  json.RawMessage
}

func start(t *testing.T) *client {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &client{t: t, in: inW, wait: map[int64]chan reply{}, events: make(chan event, 10000), done: make(chan struct{})}
	go func() { Serve(context.Background(), inR, outW, t.TempDir()); outW.Close(); close(c.done) }()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(nil, 64<<20)
		for sc.Scan() {
			var m struct {
				reply
				event
			}
			if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
				panic(err)
			}
			if m.Event != "" {
				c.events <- m.event
				continue
			}
			c.mu.Lock()
			ch := c.wait[m.ID]
			c.mu.Unlock()
			ch <- m.reply
		}
	}()
	return c
}

func (c *client) try(method string, params any) (json.RawMessage, *rpcError) {
	c.t.Helper()
	ch := make(chan reply, 1)
	c.mu.Lock()
	c.id++
	c.wait[c.id] = ch
	b := must(json.Marshal(obj{"id": c.id, "method": method, "params": params}))
	c.in.Write(append(b, '\n'))
	c.mu.Unlock()
	select {
	case r := <-ch:
		return r.Result, r.Error
	case <-time.After(30 * time.Second):
		c.t.Fatalf("%s: no reply", method)
		return nil, nil
	}
}

func (c *client) call(method string, params, out any) {
	c.t.Helper()
	r, e := c.try(method, params)
	if e != nil {
		c.t.Fatalf("%s: %s", method, e.Message)
	}
	if out != nil {
		if err := json.Unmarshal(r, out); err != nil {
			c.t.Fatalf("%s: %v", method, err)
		}
	}
}

func (c *client) until(name string, ok func(json.RawMessage) bool) {
	c.t.Helper()
	limit := time.After(25 * time.Second)
	for {
		select {
		case e := <-c.events:
			if e.Event == "log" {
				c.t.Log(string(e.Data))
			}
			if e.Event == name && ok(e.Data) {
				return
			}
		case <-limit:
			c.t.Fatalf("no such %s event", name)
		}
	}
}

func (c *client) state(want string) {
	c.t.Helper()
	c.until("state", func(d json.RawMessage) bool {
		var s struct{ State string }
		json.Unmarshal(d, &s)
		return s.State == want
	})
}

// sshd is an SSH server that can be cut off and brought back.
type sshd struct {
	cfg   *ssh.ServerConfig
	addr  string
	ln    net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func newSSHD() *sshd {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s := &sshd{addr: "127.0.0.1:0", cfg: &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if string(pw) == "pw" {
			return nil, nil
		}
		return nil, fmt.Errorf("no")
	}}}
	s.cfg.AddHostKey(must(ssh.NewSignerFromKey(k)))
	return s
}

func (s *sshd) up() {
	s.ln = must(net.Listen("tcp", s.addr))
	s.addr = s.ln.Addr().String()
	go func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			go s.serve(c)
		}
	}(s.ln)
}

func (s *sshd) down() {
	s.ln.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
	s.conns = nil
}

func (s *sshd) serve(c net.Conn) {
	_, chans, reqs, err := ssh.NewServerConn(c, s.cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		var d struct {
			Host  string
			Port  uint32
			OHost string
			OPort uint32
		}
		ssh.Unmarshal(nc.ExtraData(), &d)
		go func() {
			host := d.Host
			if strings.HasSuffix(host, ".test") {
				host = "127.0.0.1"
			}
			up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(d.Port))))
			if err != nil {
				nc.Reject(ssh.ConnectionFailed, err.Error())
				return
			}
			ch, r, err := nc.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(r)
			go func() { io.Copy(up, ch); up.(*net.TCPConn).CloseWrite() }()
			io.Copy(ch, up)
			ch.Close()
			up.Close()
		}()
	}
}

func dnsServer(t *testing.T) string {
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		n := q.Question[0]
		switch {
		case n.Name == "missing.test.":
			m.Rcode = dns.RcodeNameError
		case n.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, must(dns.NewRR(n.Name+" 60 IN A 127.0.0.1")))
		case n.Qtype == dns.TypeAAAA:
			m.Answer = append(m.Answer, must(dns.NewRR(n.Name+" 60 IN AAAA 2001:db8::7")))
		case n.Qtype == dns.TypePTR:
			m.Answer = append(m.Answer, must(dns.NewRR(n.Name+" 60 IN PTR one.test.")))
		}
		w.WriteMsg(m)
	})
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	s := &dns.Server{Listener: ln, Handler: h}
	go s.ActivateAndServe()
	t.Cleanup(func() { s.Shutdown() })
	return ln.Addr().String()
}

func freePort() int {
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestSession(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen", r.Method+" "+r.Host)
		if r.Method == "POST" {
			io.Copy(w, r.Body)
			return
		}
		io.WriteString(w, "hello")
	}))
	defer web.Close()
	secure := httptest.NewTLSServer(web.Config.Handler)
	defer secure.Close()
	tools.PingURLs = []string{web.URL + "/generate_204"}
	webPort := web.URL[strings.LastIndexByte(web.URL, ':')+1:]
	dnsAddr := dnsServer(t)
	srv := newSSHD()
	srv.up()
	defer func() { srv.down() }()

	c := start(t)
	var info struct {
		Defaults obj
		Xray     string
	}
	c.call("info", nil, &info)
	if info.Xray == "" || info.Defaults["mode"] != "vpn" {
		t.Fatalf("%+v", info)
	}
	if _, e := c.try("nope", nil); e == nil {
		t.Fatal("unknown method accepted")
	}
	if _, e := c.try("quick_ping", nil); e == nil {
		t.Fatal("ping without a connection")
	}

	_, port, _ := net.SplitHostPort(srv.addr)
	pn, _ := strconv.Atoi(port)
	prof := obj{"id": "p1", "name": "test", "type": "ssh", "server": "127.0.0.1", "port": pn, "username": "u", "password": "pw"}
	bad := obj{"id": "p2", "name": "bad", "type": "ssh", "server": "127.0.0.1", "port": pn, "username": "u", "password": "wrong"}
	local := freePort()
	st := obj{"mode": "proxy", "proxy_port": local, "dns": []string{dnsAddr}, "reconnect_delay": 1}

	// Pings run on their own connections and report one by one.
	c.call("ping", obj{"profiles": []any{prof, bad, nil}, "settings": st}, nil)
	seen := map[string]bool{}
	for len(seen) < 2 {
		c.until("ping", func(d json.RawMessage) bool {
			var r struct {
				ProfileID string `json:"profile_id"`
				MS        int64
				Error     string
			}
			json.Unmarshal(d, &r)
			if (r.ProfileID == "p1") != (r.MS > 0) || (r.ProfileID == "p2") != (r.Error != "") {
				t.Errorf("ping: %+v", r)
			}
			seen[r.ProfileID] = true
			return true
		})
	}

	c.call("connect", obj{"profile": bad, "settings": st}, nil)
	c.until("state", func(d json.RawMessage) bool {
		var s struct{ State, Error string }
		json.Unmarshal(d, &s)
		return s.State == "stopped" && s.Error != ""
	})

	c.call("connect", obj{"profile": prof, "settings": st}, nil)
	c.until("host_key", func(d json.RawMessage) bool { return strings.Contains(string(d), "SHA256:") })
	c.state("connected")
	addr := fmt.Sprint("127.0.0.1:", local)
	proxies := map[string]*http.Client{}
	for _, p := range []string{"http", "socks5"} {
		u := must(url.Parse(p + "://" + addr))
		proxies[p] = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true, TLSClientConfig: secure.Client().Transport.(*http.Transport).TLSClientConfig}}
	}
	get := func() {
		t.Helper()
		for name, cl := range proxies {
			for _, u := range []string{"http://web.test:" + webPort, secure.URL} {
				r, err := cl.Get(u)
				if err != nil {
					t.Fatalf("%s %s: %v", name, u, err)
				}
				b, _ := io.ReadAll(r.Body)
				r.Body.Close()
				if string(b) != "hello" {
					t.Fatalf("%s: %q", name, b)
				}
			}
			big := strings.Repeat("0123456789abcdef", 1<<16)
			r, err := cl.Post(web.URL, "text/plain", strings.NewReader(big))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			if string(b) != big {
				t.Fatalf("%s: upload damaged", name)
			}
		}
	}
	get()

	// SOCKS4a
	s4 := must(net.Dial("tcp", addr))
	wp, _ := strconv.Atoi(webPort)
	s4.Write(append([]byte{4, 1, byte(wp >> 8), byte(wp), 0, 0, 0, 1, 'u', 0}, "web.test\x00"...))
	rep := make([]byte, 8)
	io.ReadFull(s4, rep)
	if rep[1] != 90 {
		t.Fatalf("socks4: %v", rep)
	}
	io.WriteString(s4, "GET / HTTP/1.0\r\n\r\n")
	if b, _ := io.ReadAll(s4); !strings.HasSuffix(string(b), "hello") {
		t.Fatalf("socks4: %q", b)
	}

	// DNS over the SOCKS5 UDP relay is answered through the tunnel although
	// this server carries no UDP.
	ctl := must(net.Dial("tcp", addr))
	defer ctl.Close()
	ctl.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rep = make([]byte, 12)
	if _, err := io.ReadFull(ctl, rep); err != nil || rep[3] != 0 {
		t.Fatal(rep, err)
	}
	q := new(dns.Msg)
	q.SetQuestion("one.test.", dns.TypeA)
	uc := must(net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", int(rep[10])<<8|int(rep[11]))))
	uc.Write(append([]byte{0, 0, 0, 1, 9, 9, 9, 9, 0, 53}, must(q.Pack())...))
	uc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1500)
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatal("dns over udp: ", err)
	}
	var ans dns.Msg
	if err := ans.Unpack(buf[10:n]); err != nil || len(ans.Answer) != 1 || ans.Id != q.Id {
		t.Fatal(err, ans)
	}

	// Tools use the tunnel while it is up.
	var ms int64
	c.call("quick_ping", nil, &ms)
	var hp obj
	c.call("http_ping", obj{"url": "web.test:" + webPort}, &hp)
	if ms < 1 || hp["status"] != "200 OK" {
		t.Fatal(ms, hp)
	}
	var ips struct{ IPv4, IPv6, Names []string }
	c.call("host_to_ip", obj{"host": "https://one.test/x", "dns": dnsAddr}, &ips)
	if len(ips.IPv4) != 1 || len(ips.IPv6) != 1 {
		t.Fatalf("%+v", ips)
	}
	c.call("host_to_ip", obj{"host": "9.9.9.9", "dns": dnsAddr}, &ips)
	if len(ips.Names) != 1 || ips.Names[0] != "one.test" {
		t.Fatalf("%+v", ips)
	}
	if _, e := c.try("host_to_ip", obj{"host": "missing.test", "dns": dnsAddr}); e == nil || e.Message != "no such host" {
		t.Fatal(e)
	}
	for _, x := range []struct {
		p    obj
		want string
	}{
		{obj{"url": "web.test:" + webPort}, "X-Seen: GET web.test:" + webPort},
		{obj{"url": web.URL, "method": "HEAD", "proxy_host": "127.0.0.1", "proxy_port": local}, "200 OK"},
		{obj{"url": secure.URL, "sni": "bug.test"}, "SNI bug.test"},
		{obj{"url": secure.URL, "proxy_host": "127.0.0.1", "proxy_port": local}, "X-Seen: GET"},
		{obj{"url": secure.URL, "method": "CONNECT", "proxy_host": "127.0.0.1", "proxy_port": local}, "Response: HTTP/1.1 200"},
		{obj{"url": "http://127.0.0.1:1"}, "Error: "},
	} {
		var lines []string
		c.call("host_check", x.p, &lines)
		if !strings.Contains(strings.Join(lines, "\n"), x.want) {
			t.Errorf("host_check %v:\n%s", x.p, strings.Join(lines, "\n"))
		}
	}

	// Lose the server, then get it back.
	srv.down()
	c.state("reconnecting")
	srv.up()
	c.state("connected")
	get()

	// A second connect replaces the first and gets the same port.
	c.call("connect", obj{"profile": prof, "settings": st}, nil)
	c.state("connected")
	get()
	var status struct{ Up, Down int64 }
	c.call("status", nil, &status)
	if status.Up < 1<<20 || status.Down < 1<<20 {
		t.Errorf("%+v", status)
	}
	c.call("disconnect", nil, nil)
	c.state("stopped")
	if _, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		t.Error("the proxy is still open")
	}

	// Leaving the interface ends the core, even while connected.
	c.call("connect", obj{"profile": prof, "settings": st}, nil)
	c.state("connected")
	c.in.Close()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the core kept running")
	}
	if _, err := (proxy.Direct).Dial("tcp", addr); err == nil {
		t.Error("the proxy is still open")
	}
}

func TestProfileMethods(t *testing.T) {
	c := start(t)
	defer c.in.Close()
	link := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443?type=ws&security=tls&sni=s&path=%2Fp#ශ්‍රී%20ලංකා"
	var ps []obj
	c.call("import", obj{"text": link}, &ps)
	if len(ps) != 1 || ps[0]["label"] != "VLESS + WS + TLS" || ps[0]["name"] != "ශ්‍රී ලංකා" {
		t.Fatalf("%+v", ps)
	}
	var l, png, back string
	c.call("link", obj{"profile": ps[0]}, &l)
	c.call("qr_encode", obj{"text": l, "size": 400}, &png)
	c.call("qr_decode", obj{"image": png}, &back)
	if back != l {
		t.Fatalf("%q\n%q", back, l)
	}
	var xc string
	c.call("xray_config", obj{"profile": ps[0]}, &xc)
	c.call("import", obj{"text": xc, "filename": "x.json"}, &ps)
	if ps[0]["type"] != "xray_json" || ps[0]["server"] != "a.example" {
		t.Fatalf("%+v", ps)
	}
	c.call("validate", obj{"profile": ps[0]}, nil)
	var file string
	c.call("export", obj{"profiles": ps, "options": obj{"password": "x", "lock": true, "note": "hi"}}, &file)
	if _, e := c.try("import", obj{"text": file}); e == nil || e.Code != "password" {
		t.Fatal(e)
	}
	c.call("import", obj{"text": file, "password": "x"}, &ps)
	if ps[0]["locked"] != true {
		t.Fatal(ps)
	}
	for _, m := range []string{"link", "native_config", "xray_config"} {
		if _, e := c.try(m, obj{"profile": ps[0]}); e == nil {
			t.Errorf("%s gave a locked config away", m)
		}
	}
	for _, m := range []string{"validate", "link", "native_config", "connect"} {
		if _, e := c.try(m, nil); e == nil || strings.Contains(e.Message, "internal") {
			t.Errorf("%s: %v", m, e)
		}
	}
	if _, e := c.try("validate", obj{"profile": obj{"type": "xray_json", "json": `{"outbounds":[{"protocol":"nope"}]}`}}); e == nil {
		t.Error("bad Xray JSON accepted")
	}
	var pl string
	c.call("payload", obj{"url_host": "a.test", "method": "GET", "websocket": true}, &pl)
	if !strings.Contains(pl, "Upgrade: websocket[crlf]") {
		t.Error(pl)
	}
}
