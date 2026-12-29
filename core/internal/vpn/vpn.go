// Package vpn routes the whole machine through the tunnel: a TUN device, policy
// routing and an nftables table that keeps DNS from leaking.
package vpn

import (
	"context"
	"net"
	"net/netip"

	"github.com/xjasonlyu/tun2socks/v2/log"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
)

// Device is the name of the TUN interface.
const Device = "netmod0"

// OpenVPNDevice is the interface used by OpenVPN profiles.
const OpenVPNDevice = "netmod1"

// Config describes the VPN to bring up.
type Config struct {
	Backend     Backend
	DNSPort     int  // local DNS forwarder
	IPv6        bool // carry IPv6; otherwise it is blocked
	PreventLeak bool
	MTU         int
	UDPIdle     int
	Log         func(string, ...any)
}

// Backend carries the traffic arriving on the TUN device.
type Backend interface {
	Dial(ctx context.Context, address string) (net.Conn, error)
	ListenPacket(ctx context.Context) (net.PacketConn, error)
	DNSPacket() net.PacketConn
	ServeDNS(net.Conn)
}

// handler adapts Backend to tun2socks.
type handler struct{ b Backend }

func (h handler) DialContext(ctx context.Context, m *M.Metadata) (net.Conn, error) {
	if m.DstPort == 53 {
		a, b := net.Pipe()
		go h.b.ServeDNS(b)
		return a, nil
	}
	return h.b.Dial(ctx, m.DestinationAddress())
}

func (h handler) DialUDP(m *M.Metadata) (net.PacketConn, error) {
	if m.DstPort == 53 {
		return h.b.DNSPacket(), nil
	}
	if blockedUDP(m.DstIP) {
		return nil, net.ErrClosed
	}
	return h.b.ListenPacket(context.Background())
}

// blockedUDP filters local discovery traffic that must not enter the tunnel.
func blockedUDP(ip netip.Addr) bool {
	return ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func init() {
	if l, err := log.NewLeveled(log.SilentLevel); err == nil {
		log.SetLogger(l)
	}
}
