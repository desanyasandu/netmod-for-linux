// Package engine runs one connection: outbound, DNS, local proxy and VPN, and
// keeps it alive.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"netmod/core/internal/dnsfwd"
	"netmod/core/internal/inbound"
	"netmod/core/internal/netx"
	"netmod/core/internal/outbound"
	"netmod/core/internal/profile"
	"netmod/core/internal/vpn"
)

// Settings are the user's preferences.
type Settings struct {
	Mode        string   `json:"mode"` // vpn or proxy
	ProxyPort   int      `json:"proxy_port"`
	ShareProxy  bool     `json:"share_proxy"` // accept proxy clients from the LAN
	DNS         []string `json:"dns"`
	IPv6        bool     `json:"ipv6"`
	PreventLeak bool     `json:"prevent_dns_leak"`
	MTU         int      `json:"mtu"`

	Reconnect      bool `json:"reconnect"`
	ReconnectDelay int  `json:"reconnect_delay"`
	ConnectTimeout int  `json:"connect_timeout"`

	KeepAlive   int    `json:"ssh_keepalive"`
	UDPGW       string `json:"udpgw"`
	UDPGWBuffer int    `json:"udpgw_buffer"`

	AllowInsecure    bool   `json:"allow_insecure"`
	Mux              bool   `json:"mux"`
	MuxConcurrency   int    `json:"mux_concurrency"`
	XUDPConcurrency  int    `json:"xudp_concurrency"`
	XUDPProxyUDP443  string `json:"xudp_proxy_udp443"`
	Fragment         bool   `json:"fragment"`
	FragmentPackets  string `json:"fragment_packets"`
	FragmentLength   string `json:"fragment_length"`
	FragmentInterval string `json:"fragment_interval"`
	Sniffing         bool   `json:"sniffing"`
	FakeDNS          bool   `json:"fakedns"`
	TLSFingerprint   string `json:"tls_fingerprint"`
}

// Defaults are the settings of a fresh install.
func Defaults() Settings {
	return Settings{
		Mode: "vpn", ProxyPort: 10808, DNS: []string{"1.1.1.1", "1.0.0.1"}, PreventLeak: true, MTU: 1500,
		Reconnect: true, ReconnectDelay: 3, ConnectTimeout: 30, KeepAlive: 20, UDPGW: "127.0.0.1:7300", UDPGWBuffer: 64,
		MuxConcurrency: 8, XUDPConcurrency: 8, XUDPProxyUDP443: "reject",
		FragmentPackets: "tlshello", FragmentLength: "100-200", FragmentInterval: "10-20", Sniffing: true, TLSFingerprint: "none",
	}
}

// Connection states.
const (
	Stopped      = "stopped"
	Connecting   = "connecting"
	Connected    = "connected"
	Reconnecting = "reconnecting"
	Stopping     = "stopping"
)

// Status describes the engine to the user interface.
type Status struct {
	State     string `json:"state"`
	ProfileID string `json:"profile_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Error     string `json:"error,omitempty"`
	Since     int64  `json:"since,omitempty"` // Unix time of the connection
	Proxy     string `json:"proxy,omitempty"`
	Mode      string `json:"mode,omitempty"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
}

// Events receives everything the engine reports.
type Events struct {
	Log     func(string)
	State   func(Status)
	HostKey func(profileID, fingerprint string)
}

// Engine runs at most one connection.
type Engine struct {
	ev     Events
	runDir string

	op     sync.Mutex // serialises Start and Stop
	mu     sync.Mutex
	st     Status
	cancel context.CancelFunc
	ended  chan struct{}
	run    *run

	up, down atomic.Int64
}

// New creates an engine that keeps temporary files in runDir.
func New(runDir string, ev Events) *Engine {
	return &Engine{ev: ev, runDir: runDir, st: Status{State: Stopped}}
}

func (e *Engine) logf(f string, a ...any) { e.ev.Log(fmt.Sprintf(f, a...)) }

// Status returns the current status.
func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.st
	s.Up, s.Down = e.up.Load(), e.down.Load()
	return s
}

func (e *Engine) set(f func(*Status)) {
	e.mu.Lock()
	f(&e.st)
	e.mu.Unlock()
	e.ev.State(e.Status())
}

// OutboundOptions translates settings for the outbound package.
func OutboundOptions(s Settings, runDir string, log func(string, ...any)) outbound.Options {
	return outbound.Options{
		Log: log, DNS: withPorts(s.DNS), IPv6: s.IPv6, KeepAlive: time.Duration(s.KeepAlive) * time.Second, UDPGW: s.UDPGW, UDPGWBuffer: s.UDPGWBuffer,
		AllowInsecure: s.AllowInsecure, Mux: s.Mux, MuxConcurrency: s.MuxConcurrency, XUDPConcurrency: s.XUDPConcurrency, XUDPProxyUDP443: s.XUDPProxyUDP443,
		Fragment: s.Fragment, FragmentPackets: s.FragmentPackets, FragmentLength: s.FragmentLength, FragmentInterval: s.FragmentInterval,
		Sniffing: s.Sniffing, FakeDNS: s.FakeDNS, TLSFingerprint: s.TLSFingerprint, RunDir: runDir, OpenVPNDevice: vpn.OpenVPNDevice,
	}
}

func withPorts(in []string) (out []string) {
	for _, s := range in {
		if s != "" {
			out = append(out, netx.WithPort(s, "53"))
		}
	}
	return out
}

// Start connects in the background. A running connection is replaced.
func (e *Engine) Start(p *profile.Profile, s Settings) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Expired(time.Now()) {
		return fmt.Errorf("this config expired on %s", p.Expires)
	}
	if s.Mode != "proxy" {
		if err := vpn.Check(); err != nil {
			return err
		}
	}
	e.op.Lock()
	defer e.op.Unlock()
	e.stop()

	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	e.up.Store(0)
	e.down.Store(0)
	e.mu.Lock()
	e.cancel, e.ended = cancel, ended
	e.mu.Unlock()
	e.set(func(st *Status) { *st = Status{State: Connecting, ProfileID: p.ID, Name: p.Name, Mode: s.Mode} })
	go func() {
		defer close(ended)
		err := e.main(ctx, p, s)
		msg := ""
		if err != nil && ctx.Err() == nil {
			msg = err.Error()
			e.logf("Error: %s", msg)
		}
		cancel()
		e.logf("Disconnected")
		e.set(func(st *Status) { st.State, st.Error, st.Since, st.Proxy = Stopped, msg, 0, "" })
	}()
	return nil
}

// Stop disconnects and waits until the network is restored.
func (e *Engine) Stop() {
	e.op.Lock()
	defer e.op.Unlock()
	e.stop()
}

func (e *Engine) stop() {
	e.mu.Lock()
	cancel, ended := e.cancel, e.ended
	e.cancel = nil
	e.mu.Unlock()
	if cancel == nil {
		return
	}
	select {
	case <-ended:
		return
	default:
	}
	e.set(func(st *Status) { st.State = Stopping })
	cancel()
	<-ended
}

// run is the live part of a connection. The outbound is swapped on reconnect
// while the VPN stays up, so nothing leaks in between.
type run struct {
	e    *Engine
	dns  *dnsfwd.Forwarder
	mu   sync.Mutex
	out  outbound.Outbound
	wait chan struct{} // closed when out is set
}

var errOffline = errors.New("not connected")

func (r *run) setOut(o outbound.Outbound) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case o == nil && r.out != nil:
		r.wait = make(chan struct{})
	case o != nil && r.out == nil:
		close(r.wait)
	}
	r.out = o
}

func (r *run) get(ctx context.Context) (outbound.Outbound, error) {
	r.mu.Lock()
	o, w := r.out, r.wait
	r.mu.Unlock()
	if o != nil {
		return o, nil
	}
	select {
	case <-w:
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.out != nil {
			return r.out, nil
		}
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
	}
	return nil, errOffline
}

func (r *run) Dial(ctx context.Context, address string) (net.Conn, error) {
	o, err := r.get(ctx)
	if err != nil {
		return nil, err
	}
	c, err := o.Dial(ctx, address)
	if err != nil {
		return nil, err
	}
	return &countConn{c, r.e}, nil
}

func (r *run) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	o, err := r.get(ctx)
	if err != nil {
		return nil, err
	}
	pc, err := o.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	return &countPacket{pc, r.e}, nil
}

func (r *run) LookupIP(ctx context.Context, host string) (netip.Addr, error) {
	return r.dns.LookupIP(ctx, host)
}
func (r *run) DNSPacket() net.PacketConn { return r.dns.PacketConn() }
func (r *run) ServeDNS(c net.Conn)       { r.dns.ServeConn(c) }

type countConn struct {
	net.Conn
	e *Engine
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.e.down.Add(int64(n))
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.e.up.Add(int64(n))
	return n, err
}

func (c *countConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}

type countPacket struct {
	net.PacketConn
	e *Engine
}

func (c *countPacket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(p)
	c.e.down.Add(int64(n))
	return n, a, err
}

func (c *countPacket) WriteTo(p []byte, a net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, a)
	c.e.up.Add(int64(n))
	return n, err
}

func (e *Engine) main(ctx context.Context, p *profile.Profile, s Settings) error {
	useVPN := s.Mode != "proxy"
	netx.SetFallbackDNS(s.DNS)
	netx.SetMarking(useVPN)
	defer netx.SetMarking(false)

	opt := OutboundOptions(s, e.runDir, e.logf)
	opt.OnHostKey = func(fp string) {
		p.SSH.HostKey = fp // later reconnects must see the same key
		if e.ev.HostKey != nil {
			e.ev.HostKey(p.ID, fp)
		}
	}
	timeout := time.Duration(s.ConnectTimeout) * time.Second
	if timeout < 5*time.Second {
		timeout = 30 * time.Second
	}
	connect := func() (outbound.Outbound, error) {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return outbound.Connect(cctx, p, opt)
	}

	r := &run{e: e, wait: make(chan struct{})}
	r.dns = dnsfwd.New(r, s.DNS, s.IPv6, s.FakeDNS)
	defer r.dns.Close()

	e.logf("Connecting to %s", p.Name)
	out, err := connect()
	if err != nil && p.Type == profile.SSH && ctx.Err() == nil {
		// Injected connections often fail once before the host lets them in.
		e.logf("%v; trying once more", err)
		out, err = connect()
	}
	if err != nil {
		return err
	}
	r.setOut(out)
	defer func() {
		r.mu.Lock()
		o := r.out
		r.mu.Unlock()
		if o != nil {
			o.Close()
		}
	}()

	host := "127.0.0.1"
	if s.ShareProxy {
		host = "0.0.0.0"
	}
	proxy, err := inbound.Listen(net.JoinHostPort(host, strconv.Itoa(s.ProxyPort)), r)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("local proxy port %d is not allowed", s.ProxyPort)
		}
		return fmt.Errorf("local proxy port %d is in use; choose another in Settings", s.ProxyPort)
	}
	defer proxy.Close()
	e.logf("Local SOCKS/HTTP proxy on %s", proxy.Addr())

	if useVPN {
		port, err := r.dns.Listen()
		if err != nil {
			return err
		}
		v, err := vpn.Start(vpn.Config{Backend: r, DNSPort: port, IPv6: s.IPv6, PreventLeak: s.PreventLeak, MTU: s.MTU, Log: e.logf})
		if err != nil {
			return err
		}
		defer v.Close()
		e.logf("VPN interface %s is up", vpn.Device)
	}

	e.mu.Lock()
	e.run = r
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.run = nil
		e.mu.Unlock()
	}()
	connected := func() {
		e.logf("Connected")
		e.set(func(st *Status) {
			st.State, st.Error, st.Proxy = Connected, "", proxy.Addr().String()
			if st.Since == 0 {
				st.Since = time.Now().Unix()
			}
		})
	}
	connected()

	for {
		reason, ok := waitLoss(ctx, out)
		if !ok {
			return nil
		}
		e.logf("%s", reason)
		r.setOut(nil)
		out.Close()
		r.dns.Flush()
		if !s.Reconnect {
			return errors.New(reason)
		}
		e.set(func(st *Status) { st.State, st.Error = Reconnecting, reason })
		delay := time.Duration(max(s.ReconnectDelay, 1)) * time.Second
		for n := 1; ; n++ {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(delay):
			}
			e.logf("Reconnecting (attempt %d)", n)
			if out, err = connect(); err == nil {
				break
			}
			if ctx.Err() != nil {
				return nil
			}
			e.logf("%v", err)
			if delay *= 2; delay > 30*time.Second {
				delay = 30 * time.Second
			}
		}
		r.setOut(out)
		connected()
	}
}

// waitLoss blocks until the connection has to be rebuilt: the protocol noticed
// a loss, the machine slept, or the network changed. ok is false when the user
// disconnected.
func waitLoss(ctx context.Context, out outbound.Outbound) (reason string, ok bool) {
	const every = 3 * time.Second
	t := time.NewTicker(every)
	defer t.Stop()
	last := time.Now().Round(0) // wall clock only: it keeps running in sleep
	id := networkID()
	changed := ""
	for {
		select {
		case <-ctx.Done():
			return "", false
		case <-out.Done():
			return "Connection lost", ctx.Err() == nil
		case <-t.C:
			now := time.Now().Round(0)
			if now.Sub(last) > every+12*time.Second {
				return "The computer was asleep", true
			}
			last = now
			cur := networkID()
			switch {
			case cur == id:
				changed = ""
			case cur == "":
				// Offline. Wait for a network before rebuilding.
			case cur == changed:
				return "The network changed", true // stable for two checks
			default:
				changed = cur
			}
		}
	}
}

// networkID identifies the current default route and its address.
func networkID() string {
	// Connecting a UDP socket sends nothing; it only picks a route.
	d := netx.Dialer(time.Second)
	c, err := d.Dial("udp4", "1.1.1.1:53")
	if err != nil {
		if c, err = d.Dial("udp6", "[2606:4700:4700::1111]:53"); err != nil {
			return ""
		}
	}
	defer c.Close()
	host, _, _ := net.SplitHostPort(c.LocalAddr().String())
	return host
}

// Active returns the running connection's backend for tools that measure it.
func (e *Engine) Active() (inbound.Backend, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.run, e.run != nil
}
