package vpn

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"netmod/core/internal/netx"
	"netmod/core/internal/sys"
)

const (
	table    = "20045"
	ruleMark = "5200"
	ruleLAN  = "5210"
	ruleDNS  = "5215"
	ruleTun  = "5220"
	tableDNS = "20046"
	nftTable = "netmod"

	tunAddr4 = "172.19.0.1/30"
	tunAddr6 = "fdfe:dcba:9876::1/126"
)

// VPN is a running VPN.
type VPN struct {
	dev       device.Device
	stack     *stack.Stack
	tunnel    *tunnel.Tunnel
	validMark string
	closed    bool
}

// Check reports what is missing to run the VPN.
func Check() error {
	if !sys.HasNetAdmin() {
		return errors.New("netmod-core lacks network permission. Reinstall the package, or run: sudo setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep " + self())
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return errors.New("/dev/net/tun is missing; load it with: sudo modprobe tun")
	}
	for _, t := range []string{"ip", "nft"} {
		if _, err := sys.Find(t); err != nil {
			return fmt.Errorf("%s is not installed; install the %s package", t, map[string]string{"ip": "iproute2", "nft": "nftables"}[t])
		}
	}
	return nil
}

func self() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/usr/bin/netmod-core"
}

// Start brings the VPN up. On failure everything is undone.
func Start(c Config) (_ *VPN, err error) {
	if err := Check(); err != nil {
		return nil, err
	}
	Cleanup()
	mtu := c.MTU
	if mtu < 1280 || mtu > 9000 {
		mtu = 1500
	}
	v := &VPN{}
	defer func() {
		if err != nil {
			v.Close()
		}
	}()
	if v.dev, err = tun.Open(Device, uint32(mtu)); err != nil {
		return nil, fmt.Errorf("cannot create the VPN interface: %w", err)
	}
	v.tunnel = tunnel.New(handler{c.Backend}, statistic.DefaultManager)
	v.tunnel.ProcessAsync()
	if v.stack, err = core.CreateStack(&core.Config{LinkEndpoint: v.dev, TransportHandler: v.tunnel}); err != nil {
		return nil, err
	}

	hasV6 := sys.ReadSysctl("net/ipv6/conf/all/disable_ipv6") == "0"
	cmds := [][]string{
		{"-4", "addr", "add", tunAddr4, "dev", Device},
		{"link", "set", Device, "up"},
		{"-4", "route", "add", "default", "dev", Device, "table", table},
	}
	if hasV6 && c.IPv6 {
		// nodad: no neighbour could answer duplicate address detection.
		cmds = append(cmds, []string{"-6", "addr", "add", tunAddr6, "dev", Device, "nodad"},
			[]string{"-6", "route", "add", "default", "dev", Device, "table", table})
	} else if hasV6 {
		cmds = append(cmds, []string{"-6", "route", "add", "unreachable", "default", "table", table})
		if c.PreventLeak {
			// Queries to an IPv6 resolver need some route before the firewall
			// can turn them over to the core; without one they would just fail.
			cmds = append(cmds, []string{"-6", "addr", "add", tunAddr6, "dev", Device, "nodad"},
				[]string{"-6", "route", "add", "default", "dev", Device, "table", tableDNS})
			for _, proto := range []string{"udp", "tcp"} {
				cmds = append(cmds, []string{"-6", "rule", "add", "pref", ruleDNS, "ipproto", proto, "dport", "53", "lookup", tableDNS})
			}
		}
	}
	// Replies to marked packets must pass strict reverse path filtering.
	const validMark = "net/ipv4/conf/all/src_valid_mark"
	if old := sys.ReadSysctl(validMark); old == "0" && sys.WriteSysctl(validMark, "1") == nil {
		v.validMark = old
	}
	for _, a := range cmds {
		if _, err := sys.Run("", "ip", a...); err != nil {
			return nil, err
		}
	}
	if _, err := sys.Run(ruleset(c, hasV6), "nft", "-f", "-"); err != nil {
		if c.PreventLeak {
			return nil, fmt.Errorf("DNS leak protection: %w", err)
		}
		c.Log("Firewall rules could not be set: %v", err)
	}
	// Rules come last: from here on traffic enters the tunnel.
	for _, fam := range families(hasV6) {
		for _, r := range rules() {
			if _, err := sys.Run("", "ip", append([]string{fam, "rule", "add"}, r...)...); err != nil {
				return nil, err
			}
		}
	}
	sys.Run("", "resolvectl", "flush-caches")
	return v, nil
}

func families(v6 bool) []string {
	if v6 {
		return []string{"-4", "-6"}
	}
	return []string{"-4"}
}

func rules() [][]string {
	return [][]string{
		// The core's own sockets use the normal routes.
		{"pref", ruleMark, "fwmark", strconv.Itoa(netx.Mark), "lookup", "main"},
		// Local networks stay reachable; only the default route is replaced.
		{"pref", ruleLAN, "lookup", "main", "suppress_prefixlength", "0"},
		{"pref", ruleTun, "lookup", table},
	}
}

func ruleset(c Config, hasV6 bool) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("table inet %s", nftTable)
	p("delete table inet %s", nftTable)
	p("table inet %s {", nftTable)
	p(" chain save_mark { type filter hook output priority mangle; meta mark %#x ct mark set meta mark; }", netx.Mark)
	p(" chain restore_mark { type filter hook prerouting priority mangle; ct mark %#x meta mark set ct mark; }", netx.Mark)
	if c.PreventLeak {
		// Whatever server a program asks, the query is answered by the core.
		p(" chain dns { type nat hook output priority -100;")
		p("  meta mark %#x return", netx.Mark)
		p(`  oifname "lo" return`)
		p("  meta l4proto { tcp, udp } th dport 53 redirect to :%d", c.DNSPort)
		p(" }")
		p(" chain leak { type filter hook output priority filter;")
		p("  meta mark %#x accept", netx.Mark)
		p(`  oifname { "lo", "%s" } accept`, Device)
		p("  ct status dnat accept")
		p("  meta l4proto { tcp, udp } th dport { 53, 853 } reject")
		p(" }")
	}
	if hasV6 && !c.IPv6 {
		for _, hook := range []string{"output", "forward"} {
			p(" chain v6_%s { type filter hook %s priority filter;", hook, hook)
			p("  meta mark %#x accept", netx.Mark)
			p(`  oifname "lo" accept`)
			p("  ip6 daddr 2000::/3 reject")
			p(" }")
		}
	}
	p("}")
	return b.String()
}

// Close takes the VPN down and restores the network.
func (v *VPN) Close() {
	if v.closed {
		return
	}
	v.closed = true
	removeRules()
	if v.validMark != "" {
		sys.WriteSysctl("net/ipv4/conf/all/src_valid_mark", v.validMark)
	}
	if v.dev != nil {
		v.dev.Close()
	}
	if v.stack != nil {
		v.stack.Close()
		v.stack.Wait()
	}
	if v.tunnel != nil {
		v.tunnel.Close()
	}
	sys.Run("", "resolvectl", "flush-caches")
}

func removeRules() {
	for _, fam := range []string{"-4", "-6"} {
		for _, pref := range []string{ruleTun, ruleDNS, ruleLAN, ruleMark} {
			// Delete repeatedly in case an earlier run left duplicates.
			for i := 0; i < 8; i++ {
				if _, err := sys.Run("", "ip", fam, "rule", "del", "pref", pref); err != nil {
					break
				}
			}
		}
		sys.Run("", "ip", fam, "route", "flush", "table", table)
		sys.Run("", "ip", fam, "route", "flush", "table", tableDNS)
	}
	sys.Run("", "nft", "delete", "table", "inet", nftTable)
}

// Cleanup removes what a crashed run may have left behind.
func Cleanup() {
	if !sys.HasNetAdmin() {
		return
	}
	removeRules()
	if _, err := os.Stat("/sys/class/net/" + Device); err == nil {
		sys.Run("", "ip", "link", "del", Device)
	}
}
