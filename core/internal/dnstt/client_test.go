package dnstt

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// ask forwards one DNS message to the tunnel server, as a resolver would.
func ask(server string, q []byte) []byte {
	c, err := net.Dial("udp", server)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.Write(q)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 65535)
	n, _ := c.Read(b)
	return b[:n]
}

// TestResolvers runs the reference server behind each kind of resolver.
func TestResolvers(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "dnstt-server.exe")
	run := func(args ...string) {
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	run("go", "build", "-o", bin, "www.bamsoftware.com/git/dnstt.git/dnstt-server")
	key, pub := filepath.Join(dir, "key"), filepath.Join(dir, "pub")
	run(bin, "-gen-key", "-privkey-file", key, "-pubkey-file", pub)
	echo := must(net.Listen("tcp", "127.0.0.1:0"))
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	pc := must(net.ListenPacket("udp", "127.0.0.1:0"))
	server := pc.LocalAddr().String()
	pc.Close()
	cmd := exec.Command(bin, "-udp", server, "-privkey-file", key, "t.example.com", echo.Addr().String())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(300 * time.Millisecond)

	k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der := must(x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k))
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	pool := x509.NewCertPool()
	pool.AddCert(must(x509.ParseCertificate(der)))

	dot, err := tls.Listen("tcp", "127.0.0.1:853", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Skip("port 853 is not available: ", err)
	}
	defer dot.Close()
	go func() {
		for {
			c, err := dot.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var l uint16
					if binary.Read(c, binary.BigEndian, &l) != nil {
						return
					}
					q := make([]byte, l)
					io.ReadFull(c, q)
					go func() {
						a := ask(server, q)
						c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
					}()
				}
			}()
		}
	}()
	dohLn := must(net.Listen("tcp", "127.0.0.1:0"))
	doh := &http.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(ask(server, q))
	})}
	go doh.ServeTLS(dohLn, "", "")
	defer doh.Close()

	rootCAs = pool
	key2 := strings.TrimSpace(string(must(os.ReadFile(pub))))
	for name, c := range map[string][2]string{
		"udp": {server, ""}, "dot": {"127.0.0.1:853", ""}, "dot go tls": {"127.0.0.1:853", "none"},
		"doh": {"https://" + dohLn.Addr().String() + "/dns-query", "Chrome_120"}, "doh go tls": {"https://" + dohLn.Addr().String() + "/dns-query", "none"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cl, err := Connect(ctx, c[0], "t.example.com", key2, c[1])
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			s := must(cl.Dial())
			msg := strings.Repeat("0123456789", 2000)
			go io.WriteString(s, msg)
			s.SetReadDeadline(time.Now().Add(20 * time.Second))
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(s, got); err != nil || string(got) != msg {
				t.Fatal("echo failed: ", err)
			}
		})
	}
	t.Run("untrusted resolver", func(t *testing.T) {
		rootCAs = nil
		if cl, err := Connect(t.Context(), "127.0.0.1:853", "t.example.com", key2, ""); err == nil {
			cl.Close()
			t.Fatal("an untrusted certificate was accepted")
		}
	})
}
