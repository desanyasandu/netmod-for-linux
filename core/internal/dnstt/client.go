// Package dnstt is a client for David Fifield's dnstt DNS tunnel.
//
// client.go is this project's; the other files are the public domain (CC0)
// dnstt-client sources, changed only to dial around the VPN and to log less.
package dnstt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"netmod/core/internal/netx"

	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

const (
	defaultUTLS = "4*random,3*Firefox_120,1*Firefox_105,3*Chrome_120,1*Chrome_102,1*iOS_14"
	idleTimeout = 2 * time.Minute
)

func logf(string, ...any) {}

// rootCAs verifies DoH and DoT resolvers; nil means the system's roots. Only
// the tests change it.
var rootCAs *x509.CertPool

// Client is an open tunnel. Each Dial opens a stream to the tunnel server.
type Client struct {
	sess  *smux.Session
	once  sync.Once
	close func()
}

// ResolverMode tells how a resolver address is used: https:// means DoH, port
// 853 means DoT, and anything else is plain UDP.
func ResolverMode(resolver string) string {
	if strings.Contains(resolver, "://") {
		return "doh"
	}
	if _, port, err := net.SplitHostPort(resolver); err == nil && port == "853" {
		return "dot"
	}
	return "udp"
}

// Connect opens a tunnel and waits until the server has answered.
func Connect(ctx context.Context, resolver, domainName, pubkeyHex, utlsSpec string) (*Client, error) {
	domain, err := dns.ParseName(strings.TrimSuffix(strings.TrimSpace(domainName), "."))
	if err != nil {
		return nil, fmt.Errorf("invalid name server %q: %w", domainName, err)
	}
	pubkey, err := noise.DecodeKey(strings.TrimSpace(pubkeyHex))
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	mtu := dnsNameCapacity(domain) - 8 - 1 - numPadding - 1
	if mtu < 80 {
		return nil, fmt.Errorf("name server %s is too long", domainName)
	}

	transport, addr, err := dialResolver(ctx, strings.TrimSpace(resolver), utlsSpec)
	if err != nil {
		return nil, fmt.Errorf("DNS resolver: %w", err)
	}
	dnsConn := NewDNSPacketConn(transport, addr, domain)
	conn, err := kcp.NewConn2(addr, nil, 0, 0, dnsConn)
	if err != nil {
		transport.Close()
		dnsConn.Close()
		return nil, err
	}
	closeAll := func() {
		conn.Close()
		dnsConn.Close()
		transport.Close()
	}
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 0, 0, 1)
	conn.SetWindowSize(turbotunnel.QueueSize/2, turbotunnel.QueueSize/2)
	conn.SetMtu(mtu)

	type result struct {
		sess *smux.Session
		err  error
	}
	done := make(chan result, 1)
	go func() {
		rw, err := noise.NewClient(conn, pubkey)
		if err != nil {
			done <- result{nil, err}
			return
		}
		cfg := smux.DefaultConfig()
		cfg.Version = 2
		cfg.KeepAliveTimeout = idleTimeout
		cfg.MaxStreamBuffer = 1 << 20
		sess, err := smux.Client(rw, cfg)
		done <- result{sess, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			closeAll()
			return nil, fmt.Errorf("DNS tunnel handshake: %w", r.err)
		}
		return &Client{sess: r.sess, close: closeAll}, nil
	case <-ctx.Done():
		closeAll()
		return nil, errors.New("the DNS tunnel server did not answer; check the resolver, name server and public key")
	}
}

// Dial opens a stream through the tunnel.
func (c *Client) Dial() (net.Conn, error) { return c.sess.OpenStream() }

// Done is closed when the tunnel is lost.
func (c *Client) Done() <-chan struct{} { return c.sess.CloseChan() }

// Close shuts the tunnel down.
func (c *Client) Close() error {
	c.once.Do(func() {
		c.sess.Close()
		c.close()
	})
	return nil
}

func dialResolver(ctx context.Context, resolver, utlsSpec string) (net.PacketConn, net.Addr, error) {
	if utlsSpec == "" {
		utlsSpec = defaultUTLS
	}
	mode := ResolverMode(resolver)
	if mode == "udp" {
		host, port, err := net.SplitHostPort(netx.WithPort(resolver, "53"))
		if err != nil {
			return nil, nil, err
		}
		ips, err := netx.LookupIP(ctx, host)
		if err != nil {
			return nil, nil, err
		}
		addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(ips[0].String(), port))
		if err != nil {
			return nil, nil, err
		}
		pc, err := netx.ListenPacket(ctx)
		return pc, addr, err
	}

	id, err := sampleUTLSDistribution(utlsSpec)
	if err != nil {
		return nil, nil, err
	}
	if mode == "doh" {
		if !strings.HasPrefix(resolver, "https://") {
			return nil, nil, errors.New("DNS over HTTPS needs an https:// address")
		}
		var rt http.RoundTripper
		if id == nil {
			t := http.DefaultTransport.(*http.Transport).Clone()
			t.Proxy = nil
			t.TLSClientConfig = &tls.Config{RootCAs: rootCAs}
			t.DialContext = netx.Dialer(dialTimeout).DialContext
			rt = t
		} else {
			rt = NewUTLSRoundTripper(&utls.Config{RootCAs: rootCAs}, id)
		}
		pc, err := NewHTTPPacketConn(rt, resolver, 32)
		return pc, turbotunnel.DummyAddr{}, err
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if id == nil {
			return (&tls.Dialer{NetDialer: netx.Dialer(dialTimeout), Config: &tls.Config{RootCAs: rootCAs}}).DialContext(ctx, network, addr)
		}
		return utlsDialContext(ctx, network, addr, &utls.Config{RootCAs: rootCAs}, id)
	}
	pc, err := NewTLSPacketConn(resolver, dial)
	return pc, turbotunnel.DummyAddr{}, err
}
