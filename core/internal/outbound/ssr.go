package outbound

import (
	"context"
	"net"
	"net/netip"
	"strconv"

	"github.com/metacubex/mihomo/adapter/outbound"
	mdialer "github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"

	"netmod/core/internal/netx"
	"netmod/core/internal/profile"
)

func init() { mdialer.DefaultSocketHook = netx.Control }

type ssrOutbound struct{ *outbound.ShadowSocksR }

func connectSSR(ctx context.Context, p *profile.Profile, o Options) (Outbound, error) {
	s := p.SSR
	if s == nil {
		s = &profile.SSROpt{}
	}
	ips, err := netx.LookupIP(ctx, p.Server)
	if err != nil {
		return nil, err
	}
	opt := outbound.ShadowSocksROption{
		Name: "ssr", Server: ips[0].String(), Port: p.Port, Password: p.Password, Cipher: p.Method,
		Obfs: s.Obfs, ObfsParam: s.ObfsParam, Protocol: s.Protocol, ProtocolParam: s.ProtocolParam, UDP: true,
	}
	if opt.Obfs == "" {
		opt.Obfs = "plain"
	}
	if opt.Protocol == "" {
		opt.Protocol = "origin"
	}
	if opt.ObfsParam == "" && opt.Obfs != "plain" {
		opt.ObfsParam = p.Server // the library would otherwise send the bare IP
	}
	out, err := outbound.NewShadowSocksR(opt)
	if err != nil {
		return nil, err
	}
	o.logf("ShadowsocksR ready: %s, %s, %s", opt.Cipher, opt.Protocol, opt.Obfs)
	return &ssrOutbound{out}, nil
}

func (s *ssrOutbound) Dial(ctx context.Context, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	m := &C.Metadata{NetWork: C.TCP, DstPort: uint16(n)}
	if ip, err := netip.ParseAddr(host); err == nil {
		m.DstIP = ip.Unmap()
	} else {
		m.Host = host
	}
	return s.ShadowSocksR.DialContext(ctx, m)
}

func (s *ssrOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	// The destination is taken from each packet; this only has to be valid.
	return s.ShadowSocksR.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: netip.IPv4Unspecified()})
}

func (s *ssrOutbound) Done() <-chan struct{} { return nil }
func (s *ssrOutbound) Close() error          { return s.ShadowSocksR.Close() }
