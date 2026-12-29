package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"netmod/core/internal/profile"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func listen(t testing.TB) net.Listener {
	ln := must(net.Listen("tcp", "127.0.0.1:0"))
	t.Cleanup(func() { ln.Close() })
	return ln
}

func portOf(a net.Addr) int {
	_, p, _ := net.SplitHostPort(a.String())
	return must(strconv.Atoi(p))
}

func serve(ln net.Listener, h func(net.Conn)) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); h(c) }()
		}
	}()
}

func tcpEcho(t testing.TB) string {
	ln := listen(t)
	serve(ln, func(c net.Conn) { io.Copy(c, c) })
	return ln.Addr().String()
}

func udpEcho(t testing.TB) *net.UDPAddr {
	pc := must(net.ListenPacket("udp", "127.0.0.1:0"))
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(b[:n], a)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

// checkTCP sends 1 MiB through o and expects it back.
func checkTCP(t *testing.T, o Outbound, addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := o.Dial(ctx, addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	defer time.AfterFunc(20*time.Second, func() { c.Close() }).Stop()
	data := make([]byte, 1<<20)
	rand.Read(data)
	go c.Write(data)
	got := make([]byte, len(data))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(data, got) {
		t.Fatal("data was damaged")
	}
}

func checkUDP(t *testing.T, o Outbound, to *net.UDPAddr) {
	t.Helper()
	pc, err := o.ListenPacket(context.Background())
	if err != nil {
		t.Fatalf("udp: %v", err)
	}
	defer pc.Close()
	buf := make([]byte, 2000)
	for i := 0; i < 5; i++ {
		msg := []byte(fmt.Sprintf("datagram %d %s", i, strings.Repeat("x", 900)))
		if _, err := pc.WriteTo(msg, to); err != nil {
			t.Fatalf("udp write: %v", err)
		}
		pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if i < 4 {
				continue // UDP may lose the first packets while a session is set up
			}
			t.Fatalf("udp read: %v", err)
		}
		if from != nil && from.String() != to.String() {
			t.Fatalf("reply from %v, want %v", from, to)
		}
		if !strings.HasPrefix(string(buf[:n]), "datagram") {
			t.Fatalf("bad reply %q", buf[:n])
		}
		return
	}
}

func connectT(t *testing.T, p *profile.Profile, o Options) Outbound {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if o.Log == nil {
		o.Log = t.Logf
	}
	out, err := Connect(ctx, p, o)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { out.Close() })
	return out
}

func connectErr(t *testing.T, p *profile.Profile, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := Connect(ctx, p, Options{Log: t.Logf})
	if err == nil {
		out.Close()
		t.Fatalf("connected, want error %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not mention %q", err, want)
	}
}

func selfSigned(names ...string) (certPEM, keyPEM []byte, cert tls.Certificate) {
	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der := must(x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k))
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(k))})
	return certPEM, keyPEM, must(tls.X509KeyPair(certPEM, keyPEM))
}

type sshServer struct {
	signer    ssh.Signer
	clientKey ssh.PublicKey
}

func newSSHServer() *sshServer {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return &sshServer{signer: must(ssh.NewSignerFromKey(k))}
}

func (s *sshServer) handle(c net.Conn) {
	cfg := &ssh.ServerConfig{
		BannerCallback: func(ssh.ConnMetadata) string { return "<font color='red'>Welcome</font>\n" },
		PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if m.User() == "user" && string(pw) == "p@ss" {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if s.clientKey != nil && bytes.Equal(k.Marshal(), s.clientKey.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	cfg.AddHostKey(s.signer)
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		var d struct {
			Host  string
			Port  uint32
			OHost string
			OPort uint32
		}
		ssh.Unmarshal(nc.ExtraData(), &d)
		go func() {
			up, err := net.Dial("tcp", net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port))))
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

// udpgwServer is a minimal badvpn-udpgw.
func udpgwServer(t testing.TB) string {
	ln := listen(t)
	serve(ln, func(c net.Conn) {
		br := bufio.NewReader(c)
		socks := map[uint16]net.Conn{}
		for {
			var h [2]byte
			if _, err := io.ReadFull(br, h[:]); err != nil {
				return
			}
			b := make([]byte, binary.LittleEndian.Uint16(h[:]))
			if _, err := io.ReadFull(br, b); err != nil {
				return
			}
			if b[0]&udpgwKeepalive != 0 {
				continue
			}
			id := binary.LittleEndian.Uint16(b[1:])
			hdr := append([]byte{0}, b[1:9]...)
			addr := &net.UDPAddr{IP: net.IP(b[3:7]), Port: int(binary.BigEndian.Uint16(b[7:]))}
			if b[0]&udpgwRebind != 0 || socks[id] == nil {
				if socks[id] != nil {
					socks[id].Close()
				}
				u := must(net.Dial("udp", addr.String()))
				socks[id] = u
				go func() {
					buf := make([]byte, 65535)
					for {
						n, err := u.Read(buf)
						if err != nil {
							return
						}
						f := binary.LittleEndian.AppendUint16(nil, uint16(len(hdr)+n))
						c.Write(append(append(f, hdr...), buf[:n]...))
					}
				}()
			}
			socks[id].Write(b[9:])
		}
	})
	return ln.Addr().String()
}

// httpProxy is a CONNECT proxy, optionally with authentication.
func httpProxy(t testing.TB, wantAuth string) net.Addr {
	ln := listen(t)
	serve(ln, func(c net.Conn) {
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != "CONNECT" {
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		if wantAuth != "" && req.Header.Get("Proxy-Authorization") != wantAuth {
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
			return
		}
		up, err := net.Dial("tcp", req.Host)
		if err != nil {
			return
		}
		defer up.Close()
		io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { io.Copy(up, br); up.Close() }()
		io.Copy(c, up)
	})
	return ln.Addr()
}

func tlsServerConfig(c tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{c}, NextProtos: []string{"h2", "http/1.1"}}
}

func tlsServer(c net.Conn, cert tls.Certificate) net.Conn {
	return tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
}

// readLine reads up to a line break without buffering past it.
func readLine(c net.Conn) string {
	var s []byte
	b := make([]byte, 1)
	for len(s) < 4096 {
		if _, err := c.Read(b); err != nil {
			break
		}
		if s = append(s, b[0]); b[0] == '\n' {
			break
		}
	}
	return string(s)
}
