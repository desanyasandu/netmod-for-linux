// Package outbound connects to servers. Every protocol is reduced to one
// interface, so the TUN device, local proxy, DNS and ping code stay
// protocol-agnostic.
package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"netmod/core/internal/profile"
)

// ErrNoUDP is returned when the server cannot carry UDP.
var ErrNoUDP = errors.New("this connection does not support UDP")

// Outbound is a live connection to a server.
type Outbound interface {
	// Dial opens a TCP connection to address (host:port) through the server.
	Dial(ctx context.Context, address string) (net.Conn, error)
	// ListenPacket opens a UDP association; WriteTo takes *net.UDPAddr.
	ListenPacket(ctx context.Context) (net.PacketConn, error)
	// Done is closed when the connection is lost. It is nil for protocols
	// that connect on demand.
	Done() <-chan struct{}
	Close() error
}

// Options are the user's settings that affect outbounds.
type Options struct {
	Log func(format string, args ...any)

	DNS  []string // resolvers used inside the tunnel
	IPv6 bool

	KeepAlive     time.Duration // SSH keepalive interval
	UDPGW         string        // default UDPGW address for SSH
	UDPGWBuffer   int           // packets queued per UDP association
	AllowInsecure bool

	Mux              bool
	MuxConcurrency   int
	XUDPConcurrency  int
	XUDPProxyUDP443  string // reject, allow, skip
	Fragment         bool
	FragmentPackets  string
	FragmentLength   string
	FragmentInterval string
	Sniffing         bool
	FakeDNS          bool
	BypassLAN        bool
	TLSFingerprint   string
	RunDir           string // private directory for temporary files
	OpenVPNDevice    string
	OnHostKey        func(fingerprint string)
}

func (o *Options) logf(format string, args ...any) {
	if o.Log != nil {
		o.Log(format, args...)
	}
}

// Connect establishes a connection for p.
func Connect(ctx context.Context, p *profile.Profile, o Options) (Outbound, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.Expired(time.Now()) {
		return nil, fmt.Errorf("this config expired on %s", p.Expires)
	}
	switch p.Type {
	case profile.SSH:
		return connectSSH(ctx, p, o)
	case profile.SSR:
		return connectSSR(ctx, p, o)
	case profile.DNSTT:
		return connectDNSTT(ctx, p, o)
	case profile.OpenVPN:
		return connectOpenVPN(ctx, p, o)
	}
	return connectXray(ctx, p, o)
}
