package outbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// relayTLS is a normal, certificate-checking TLS client.
func relayTLS(ctx context.Context, c net.Conn, sni, fingerprint string, verify bool) (net.Conn, error) {
	if !verify {
		t, _, err := wrapTLS(ctx, c, sni, "", fingerprint)
		return t, err
	}
	if id, ok := utlsIDs[strings.ToLower(fingerprint)]; ok {
		spec, err := utls.UTLSIdToSpec(id)
		if err != nil {
			return nil, err
		}
		for _, e := range spec.Extensions {
			if a, ok := e.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = []string{"http/1.1"}
			}
		}
		u := utls.UClient(c, &utls.Config{ServerName: sni}, utls.HelloCustom)
		if err := u.ApplyPreset(&spec); err != nil {
			return nil, err
		}
		return u, u.HandshakeContext(ctx)
	}
	var roots *x509.CertPool // nil: the system's
	t := tls.Client(c, &tls.Config{ServerName: sni, RootCAs: roots, NextProtos: []string{"http/1.1"}})
	return t, t.HandshakeContext(ctx)
}

// rewriteAndPipe replaces the first request line with line, then copies.
func rewriteAndPipe(client, server net.Conn, line string) {
	br := bufio.NewReader(client)
	if _, err := br.ReadString('\n'); err != nil {
		return
	}
	if _, err := io.WriteString(server, line); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		io.Copy(server, br)
		server.Close()
	}()
	io.Copy(client, server)
	client.Close()
	wg.Wait()
}

// pumpConn reads a PacketConn in the background so reads can time out.
type pumpConn struct {
	pc   net.PacketConn
	in   chan udpgwPacket
	done chan struct{}
	once sync.Once

	mu    sync.Mutex
	timer *time.Timer
	dl    chan struct{}
}

func (d *pumpConn) pump() {
	defer d.Close()
	buf := make([]byte, 65535)
	for {
		n, from, err := d.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		ua, _ := from.(*net.UDPAddr)
		pkt := udpgwPacket{append([]byte(nil), buf[:n]...), ua}
		select {
		case d.in <- pkt:
		case <-d.done:
			return
		default:
		}
	}
}

func (d *pumpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	d.mu.Lock()
	dl := d.dl
	d.mu.Unlock()
	select {
	case pkt := <-d.in:
		if pkt.from == nil {
			return copy(p, pkt.data), nil, nil
		}
		return copy(p, pkt.data), pkt.from, nil
	case <-d.done:
		return 0, nil, net.ErrClosed
	case <-dl: // nil when no deadline is set
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (d *pumpConn) WriteTo(p []byte, a net.Addr) (int, error) { return d.pc.WriteTo(p, a) }

func (d *pumpConn) Close() error {
	d.once.Do(func() {
		close(d.done)
		d.pc.Close()
	})
	return nil
}

func (d *pumpConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }

func (d *pumpConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
	}
	ch := make(chan struct{})
	d.dl = ch
	if !t.IsZero() {
		d.timer = time.AfterFunc(time.Until(t), func() { close(ch) })
	}
	return nil
}

func (d *pumpConn) SetDeadline(t time.Time) error    { return d.SetReadDeadline(t) }
func (d *pumpConn) SetWriteDeadline(time.Time) error { return nil }
