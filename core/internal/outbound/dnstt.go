package outbound

import (
	"context"
	"net"
	"strings"

	"golang.org/x/net/proxy"

	"netmod/core/internal/dnstt"
	"netmod/core/internal/profile"
)

// dnsttOutbound speaks SOCKS5 to a proxy behind a dnstt server.
type dnsttOutbound struct {
	*dnstt.Client
	auth *proxy.Auth
}

func connectDNSTT(ctx context.Context, p *profile.Profile, o Options) (Outbound, error) {
	d := p.DNSTT
	o.logf("Opening DNS tunnel to %s through %s (%s)", d.NameServer, d.Resolver, strings.ToUpper(dnstt.ResolverMode(d.Resolver)))
	c, err := dnstt.Connect(ctx, d.Resolver, d.NameServer, d.PublicKey, d.UTLS)
	if err != nil {
		return nil, err
	}
	o.logf("DNS tunnel is up")
	out := &dnsttOutbound{Client: c}
	if p.Username != "" {
		out.auth = &proxy.Auth{User: p.Username, Password: p.Password}
	}
	return out, nil
}

func (d *dnsttOutbound) Dial(ctx context.Context, address string) (net.Conn, error) {
	stream, err := d.Client.Dial()
	if err != nil {
		return nil, err
	}
	s, err := proxy.SOCKS5("tcp", "tunnel", d.auth, fixedDialer{stream})
	if err != nil {
		stream.Close()
		return nil, err
	}
	c, err := s.(proxy.ContextDialer).DialContext(ctx, "tcp", address)
	if err != nil {
		stream.Close()
		return nil, err
	}
	return c, nil
}

func (d *dnsttOutbound) ListenPacket(context.Context) (net.PacketConn, error) { return nil, ErrNoUDP }
