// Package netx provides the sockets the core itself uses to reach servers.
//
// While the VPN is up every packet on the machine is routed into the TUN
// device. The core's own sockets carry a firewall mark so that policy routing
// sends them out of the real network interface instead of looping back in.
package netx

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Mark is the firewall mark (SO_MARK) placed on the core's own sockets.
const Mark = 0x4e4d

var (
	marking atomic.Bool
	dnsMu   sync.RWMutex
	dnsList []string
)

// SetMarking turns socket marking on or off. It must be switched on before the
// tunnel connection is made, so that connection survives the route change.
func SetMarking(on bool) { marking.Store(on) }

// SetFallbackDNS sets the servers used to resolve tunnel servers when the
// system has no usable resolver of its own.
func SetFallbackDNS(servers []string) {
	dnsMu.Lock()
	defer dnsMu.Unlock()
	dnsList = nil
	for _, s := range servers {
		if s = strings.TrimSpace(s); s != "" {
			dnsList = append(dnsList, WithPort(s, "53"))
		}
	}
}

// WithPort appends port to a host that has none.
func WithPort(host, port string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// Control applies the mark. It has the signature of net.Dialer.Control.
func Control(network, address string, c syscall.RawConn) error {
	if !marking.Load() {
		return nil
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return setMark(c, Mark)
}

// Dialer returns a dialer whose connections bypass the VPN.
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: Control, Resolver: Resolver}
}

// Dial connects outside the VPN.
func Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return Dialer(20*time.Second).DialContext(ctx, network, address)
}

// ListenPacket opens a UDP socket outside the VPN.
func ListenPacket(ctx context.Context) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: Control}
	return lc.ListenPacket(ctx, "udp", "")
}

// Resolver resolves names outside the VPN.
var Resolver = &net.Resolver{PreferGo: true, Dial: dialDNS}

var dnsTurn atomic.Uint32

func dialDNS(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 4 * time.Second, Control: Control}
	servers := SystemDNS()
	dnsMu.RLock()
	servers = append(servers, dnsList...)
	dnsMu.RUnlock()
	if len(servers) == 0 {
		return d.DialContext(ctx, network, address)
	}
	// The Go resolver calls Dial again for each retry; move on to the next
	// server each time so that one dead server does not block resolution.
	n := int(dnsTurn.Add(1)-1) % len(servers)
	return d.DialContext(ctx, network, servers[n])
}

// SystemDNS returns the upstream DNS servers of this machine, leaving out
// loopback stubs such as systemd-resolved's 127.0.0.53.
func SystemDNS() []string {
	for _, f := range []string{"/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf", "/etc/resolv.conf"} {
		if s := readResolvConf(f); len(s) > 0 {
			return s
		}
	}
	return nil
}

func readResolvConf(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		w := strings.Fields(sc.Text())
		if len(w) < 2 || w[0] != "nameserver" {
			continue
		}
		host, _, _ := strings.Cut(w[1], "%")
		ip := net.ParseIP(host)
		if ip == nil || ip.IsLoopback() {
			continue
		}
		out = append(out, net.JoinHostPort(w[1], "53"))
	}
	return out
}

// LookupIP resolves host outside the VPN, IPv4 addresses first.
func LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	addrs, err := Resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var v4, v6 []net.IP
	for _, a := range addrs {
		if a.IP.To4() != nil {
			v4 = append(v4, a.IP)
		} else {
			v6 = append(v6, a.IP)
		}
	}
	if out := append(v4, v6...); len(out) > 0 {
		return out, nil
	}
	return nil, errors.New("no address found for " + host)
}

func init() {
	// Libraries linked into the core (Xray, SSH, TLS) resolve server names
	// through the default resolver, so it has to bypass the VPN as well.
	net.DefaultResolver = Resolver
}
