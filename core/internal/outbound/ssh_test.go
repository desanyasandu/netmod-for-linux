package outbound

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"netmod/core/internal/profile"
)

func sshProfile(a net.Addr) *profile.Profile {
	return &profile.Profile{Type: profile.SSH, Name: "t", Server: "127.0.0.1", Port: portOf(a), Username: "user", Password: "p@ss", SSH: &profile.SSHOpt{}}
}

func startSSH(t *testing.T) (*sshServer, net.Addr) {
	s := newSSHServer()
	ln := listen(t)
	serve(ln, s.handle)
	return s, ln.Addr()
}

func TestSSHDirect(t *testing.T) {
	_, a := startSSH(t)
	o := connectT(t, sshProfile(a), Options{UDPGW: udpgwServer(t)})
	checkTCP(t, o, tcpEcho(t))
	checkUDP(t, o, udpEcho(t))
}

func TestSSHNoUDPGW(t *testing.T) {
	_, a := startSSH(t)
	o := connectT(t, sshProfile(a), Options{UDPGW: "127.0.0.1:1"})
	if _, err := o.ListenPacket(t.Context()); err == nil {
		t.Fatal("UDP should be unavailable")
	}
}

func TestSSHKeyAndHostKey(t *testing.T) {
	s, a := startSSH(t)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s.clientKey = must(ssh.NewSignerFromKey(k)).PublicKey()
	p := sshProfile(a)
	p.Password = ""
	p.SSH.PrivateKey = string(pem.EncodeToMemory(must(ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte("secret")))))
	p.SSH.Passphrase = "secret"
	var fp string
	o := connectT(t, p, Options{OnHostKey: func(s string) { fp = s }})
	checkTCP(t, o, tcpEcho(t))
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("fingerprint %q", fp)
	}
	p.SSH.HostKey = fp
	connectT(t, p, Options{})
	p.SSH.HostKey = "SHA256:other"
	connectErr(t, p, "host key has changed")
}

func TestSSHErrors(t *testing.T) {
	_, a := startSSH(t)
	p := sshProfile(a)
	p.Password = "bad"
	connectErr(t, p, "login failed")
}

func TestSSHLossIsNoticed(t *testing.T) {
	s := newSSHServer()
	ln := listen(t)
	conns := make(chan net.Conn, 1)
	serve(ln, func(c net.Conn) { conns <- c; s.handle(c) })
	o := connectT(t, sshProfile(ln.Addr()), Options{})
	(<-conns).Close()
	select {
	case <-o.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("loss was not noticed")
	}
}

func TestSSHProxies(t *testing.T) {
	_, a := startSSH(t)
	echo := tcpEcho(t)
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
	px := httpProxy(t, auth)
	p := sshProfile(a)
	p.SSH.ProxyType, p.SSH.ProxyHost, p.SSH.ProxyPort = "http", "127.0.0.1", portOf(px)
	connectErr(t, p, "407")
	p.SSH.ProxyUser, p.SSH.ProxyPass = "u", "p"
	checkTCP(t, connectT(t, p, Options{}), echo)

	// The same proxy driven by a payload instead.
	p.SSH.Payload = "CONNECT [host_port] HTTP/1.1[crlf]Host: x[crlf]Proxy-Authorization: Basic [auth][crlf*2]"
	checkTCP(t, connectT(t, p, Options{}), echo)
}

// payloadFront answers requests with canned responses, then opens SSH.
func payloadFront(t *testing.T, s *sshServer, cert *tls.Certificate, responses ...string) (net.Addr, chan string) {
	ln := listen(t)
	got := make(chan string, 10)
	serve(ln, func(c net.Conn) {
		if cert != nil {
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				got <- "SNI " + h.ServerName
				return nil, nil
			}})
			if tc.Handshake() != nil {
				return
			}
			c = tc
		}
		br := bufio.NewReader(c)
		for _, r := range responses {
			var req strings.Builder
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					return
				}
				req.WriteString(l)
				if l == "\r\n" {
					break
				}
			}
			got <- req.String()
			io.WriteString(c, r)
		}
		s.handle(&bufConn{c, br})
	})
	return ln.Addr(), got
}

func TestSSHPayload(t *testing.T) {
	s := newSSHServer()
	echo := tcpEcho(t)
	ws := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
	cases := []struct {
		name, payload, replacer string
		position                int
		responses               []string
	}{
		{"websocket", "GET / HTTP/1.1[crlf]Host: bug.example[crlf]Upgrade: websocket[crlf][crlf]", "", 0, []string{ws}},
		{"split, error first", "GET / HTTP/1.1[crlf]Host: bug.example[crlf][crlf][split]CONNECT [host_port] HTTP/1.1[crlf][crlf]", "", 0,
			[]string{"HTTP/1.1 400 Bad Request\r\nContent-Length: 9\r\n\r\nbad stuff", ws}},
		{"body without length", "GET / HTTP/1.1[crlf][crlf][instant_split]CONNECT [host_port] HTTP/1.1[crlf][crlf]", "", 0,
			[]string{"HTTP/1.1 302 Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\n"}},
		{"ok twice", "GET / HTTP/1.1[crlf][crlf][delay_split]GET / HTTP/1.1[crlf][crlf]", "", 0, []string{"HTTP/1.1 200 OK\r\n\r\n", ws}},
		{"position", "GET / HTTP/1.1[crlf][crlf]GET / HTTP/1.1[crlf][crlf]", "", 2, []string{"HTTP/1.1 403 Forbidden\r\n\r\n", ws}},
		{"replacer", "GET / HTTP/1.1[crlf][crlf]", "HTTP/1.1 200 OK", 0, []string{"HTTP/1.1 403 Forbidden\r\n\r\n"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, got := payloadFront(t, s, nil, c.responses...)
			p := sshProfile(a)
			p.SSH.Payload, p.SSH.ResponseReplacer, p.SSH.ResponsePosition = c.payload, c.replacer, c.position
			checkTCP(t, connectT(t, p, Options{}), echo)
			if r := <-got; !strings.HasPrefix(r, "GET / HTTP/1.1\r\n") {
				t.Fatalf("request %q", r)
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		ln := listen(t)
		serve(ln, func(c net.Conn) {
			bufio.NewReader(c).ReadString('\n')
			io.WriteString(c, "HTTP/1.1 403 Forbidden\r\n\r\n")
			time.Sleep(100 * time.Millisecond)
		})
		p := sshProfile(ln.Addr())
		p.SSH.Payload = "GET / HTTP/1.1[crlf][crlf]"
		connectErr(t, p, "403 Forbidden")
	})
}

func TestSSHTLS(t *testing.T) {
	s := newSSHServer()
	echo := tcpEcho(t)
	_, _, cert := selfSigned("server.test")
	for _, c := range []struct{ version, fp, payload string }{
		{"", "", ""}, {"1.2", "", ""}, {"1.3", "", "x"}, {"", "chrome", ""}, {"", "firefox", "x"},
	} {
		t.Run("v"+c.version+c.fp+c.payload, func(t *testing.T) {
			var resp []string
			p := &profile.SSHOpt{TLS: true, SNI: "bug.example.com", TLSVersion: c.version, Fingerprint: c.fp}
			if c.payload != "" {
				p.Payload = "GET / HTTP/1.1[crlf]Host: [sni][crlf][crlf]"
				resp = []string{"HTTP/1.1 101 Switching Protocols\r\n\r\n"}
			}
			a, got := payloadFront(t, s, &cert, resp...)
			pr := sshProfile(a)
			pr.SSH = p
			checkTCP(t, connectT(t, pr, Options{}), echo)
			if v := <-got; v != "SNI bug.example.com" {
				t.Fatal(v)
			}
			if c.payload != "" {
				if v := <-got; !strings.Contains(v, "Host: bug.example.com") {
					t.Fatal(v)
				}
			}
			// Again through a proxy: CONNECT, then TLS.
			px := httpProxy(t, "")
			q := *p
			q.ProxyType, q.ProxyHost, q.ProxyPort = "http", "127.0.0.1", portOf(px)
			pr.SSH = &q
			checkTCP(t, connectT(t, pr, Options{}), echo)
		})
	}
}

// dnsttServer builds and runs the reference dnstt server.
func dnsttServer(t *testing.T, upstream string) (addr, pubkey string) {
	dir := t.TempDir()
	bin := filepath.Join(os.TempDir(), "netmod-test-dnstt-server.exe")
	if out, err := exec.Command("go", "build", "-o", bin, "www.bamsoftware.com/git/dnstt.git/dnstt-server").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	key, pub := filepath.Join(dir, "key"), filepath.Join(dir, "pub")
	if out, err := exec.Command(bin, "-gen-key", "-privkey-file", key, "-pubkey-file", pub).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	pc := must(net.ListenPacket("udp", "127.0.0.1:0"))
	addr = pc.LocalAddr().String()
	pc.Close()
	cmd := exec.Command(bin, "-udp", addr, "-privkey-file", key, "t.example.com", upstream)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	time.Sleep(300 * time.Millisecond)
	return addr, strings.TrimSpace(string(must(os.ReadFile(pub))))
}

func TestSlowDNS(t *testing.T) {
	_, a := startSSH(t)
	addr, pub := dnsttServer(t, a.String())
	p := sshProfile(a)
	p.SSH.SlowDNS = true
	p.DNSTT = &profile.DNSTTOpt{Resolver: addr, NameServer: "t.example.com", PublicKey: pub}
	checkTCP(t, connectT(t, p, Options{}), tcpEcho(t))
	p.DNSTT.PublicKey = strings.Repeat("ab", 32)
	connectErr(t, p, "DNS tunnel")
}
