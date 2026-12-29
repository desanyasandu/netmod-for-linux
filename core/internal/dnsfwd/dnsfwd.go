// Package dnsfwd answers DNS queries through the tunnel.
//
// Queries always travel over TCP, so names resolve even when the server cannot
// carry UDP.
package dnsfwd

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"netmod/core/internal/netx"
)

// Dialer opens connections through the tunnel.
type Dialer interface {
	Dial(ctx context.Context, address string) (net.Conn, error)
}

// Forwarder is a caching DNS forwarder.
type Forwarder struct {
	dialer  Dialer
	servers []string
	ipv6    bool
	noCache bool

	mu    sync.Mutex
	cache map[string]cached
	idle  []*upstream

	udp []net.PacketConn
	tcp []net.Listener
	n   atomic.Int64 // running queries from the network
}

type cached struct {
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
}

type upstream struct {
	net.Conn
	server string
	since  time.Time
}

const (
	queryTimeout = 8 * time.Second
	maxCache     = 4096
	maxIdle      = 4
	idleFor      = 8 * time.Second
	maxParallel  = 512
)

// New creates a forwarder. noCache is for FakeDNS, whose answers are private to
// one Xray instance.
func New(d Dialer, servers []string, ipv6, noCache bool) *Forwarder {
	f := &Forwarder{dialer: d, ipv6: ipv6, noCache: noCache, cache: map[string]cached{}}
	for _, s := range servers {
		if s = strings.TrimSpace(s); s != "" {
			f.servers = append(f.servers, netx.WithPort(s, "53"))
		}
	}
	if len(f.servers) == 0 {
		f.servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return f
}

// Flush forgets cached answers and idle connections, e.g. after a reconnect.
func (f *Forwarder) Flush() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cache = map[string]cached{}
	for _, u := range f.idle {
		u.Close()
	}
	f.idle = nil
}

// Exchange answers one wire-format query.
func (f *Forwarder) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	var q dns.Msg
	if err := q.Unpack(query); err != nil {
		return nil, err
	}
	m, err := f.Resolve(ctx, &q)
	if err != nil {
		m = new(dns.Msg)
		m.SetRcode(&q, dns.RcodeServerFailure)
	}
	return m.Pack()
}

// Resolve answers one query.
func (f *Forwarder) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if len(q.Question) != 1 {
		return nil, errors.New("dns: need exactly one question")
	}
	qu := q.Question[0]
	if qu.Qtype == dns.TypeAAAA && !f.ipv6 {
		m := new(dns.Msg)
		m.SetReply(q)
		m.RecursionAvailable = true
		return m, nil
	}
	key := strings.ToLower(qu.Name) + "|" + strconv.Itoa(int(qu.Qtype)) + "|" + strconv.Itoa(int(qu.Qclass))
	if m := f.lookup(key); m != nil {
		m.Id = q.Id
		m.Question = q.Question
		return m, nil
	}
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	var last error
	for _, s := range f.servers {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		m, err := f.ask(ctx, s, wire)
		cancel()
		if err != nil {
			last = err
			continue
		}
		if m.Rcode == dns.RcodeServerFailure || m.Rcode == dns.RcodeRefused {
			last = errors.New("dns: " + dns.RcodeToString[m.Rcode])
			continue
		}
		f.store(key, m)
		return m, nil
	}
	return nil, last
}

func (f *Forwarder) lookup(key string) *dns.Msg {
	f.mu.Lock()
	c, ok := f.cache[key]
	f.mu.Unlock()
	now := time.Now()
	if !ok || now.After(c.expires) {
		return nil
	}
	m := c.msg.Copy()
	age := uint32(now.Sub(c.stored) / time.Second)
	for _, sec := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range sec {
			if h := rr.Header(); h.Ttl > age {
				h.Ttl -= age
			} else {
				h.Ttl = 1
			}
		}
	}
	return m
}

func (f *Forwarder) store(key string, m *dns.Msg) {
	if f.noCache || m.Truncated || m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return
	}
	ttl := uint32(3600)
	for _, rr := range append(append([]dns.RR(nil), m.Answer...), m.Ns...) {
		ttl = min(ttl, rr.Header().Ttl)
	}
	if len(m.Answer) == 0 {
		ttl = min(ttl, 60)
	}
	if ttl == 0 {
		return
	}
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cache) >= maxCache {
		for k, c := range f.cache {
			if now.After(c.expires) || len(f.cache) >= maxCache {
				delete(f.cache, k)
			}
		}
	}
	f.cache[key] = cached{m.Copy(), now, now.Add(time.Duration(ttl) * time.Second)}
}

func (f *Forwarder) ask(ctx context.Context, server string, wire []byte) (*dns.Msg, error) {
	if u := f.take(server); u != nil {
		// The server may have closed an idle connection; retry on a new one.
		if m, err := f.roundTrip(ctx, u, wire); err == nil {
			return m, nil
		}
	}
	c, err := f.dialer.Dial(ctx, server)
	if err != nil {
		return nil, err
	}
	return f.roundTrip(ctx, &upstream{Conn: c, server: server}, wire)
}

func (f *Forwarder) take(server string) *upstream {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.idle) - 1; i >= 0; i-- {
		u := f.idle[i]
		if time.Since(u.since) > idleFor {
			u.Close()
			f.idle = append(f.idle[:i], f.idle[i+1:]...)
		} else if u.server == server {
			f.idle = append(f.idle[:i], f.idle[i+1:]...)
			return u
		}
	}
	return nil
}

func (f *Forwarder) roundTrip(ctx context.Context, u *upstream, wire []byte) (*dns.Msg, error) {
	// Not every tunnel connection implements deadlines, so close on timeout.
	stop := context.AfterFunc(ctx, func() { u.Close() })
	m, err := exchangeTCP(u, wire)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		u.Close()
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.idle) < maxIdle {
		u.since = time.Now()
		f.idle = append(f.idle, u)
	} else {
		u.Close()
	}
	return m, nil
}

func exchangeTCP(c net.Conn, wire []byte) (*dns.Msg, error) {
	b := binary.BigEndian.AppendUint16(make([]byte, 0, len(wire)+2), uint16(len(wire)))
	if _, err := c.Write(append(b, wire...)); err != nil {
		return nil, err
	}
	resp, err := readFrame(c)
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	if err := m.Unpack(resp); err != nil {
		return nil, err
	}
	if m.Id != binary.BigEndian.Uint16(wire) {
		return nil, errors.New("dns: mismatched reply")
	}
	return m, nil
}

func readFrame(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

// LookupIP resolves host through the tunnel.
func (f *Forwarder) LookupIP(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	types := []uint16{dns.TypeA}
	if f.ipv6 {
		types = append(types, dns.TypeAAAA)
	}
	var last error
	for _, t := range types {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), t)
		m, err := f.Resolve(ctx, q)
		if err != nil {
			last = err
			continue
		}
		for _, rr := range m.Answer {
			switch r := rr.(type) {
			case *dns.A:
				if a, ok := netip.AddrFromSlice(r.A.To4()); ok {
					return a, nil
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(r.AAAA); ok {
					return a, nil
				}
			}
		}
	}
	if last == nil {
		last = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return netip.Addr{}, last
}

// Listen starts serving on the same port of both loopback addresses and
// returns the port.
func (f *Forwarder) Listen() (int, error) {
	var last error
	for try := 0; try < 20; try++ {
		u, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := u.LocalAddr().(*net.UDPAddr).Port
		p := strconv.Itoa(port)
		t, err := net.Listen("tcp4", "127.0.0.1:"+p)
		if err != nil {
			u.Close()
			last = err
			continue
		}
		f.udp, f.tcp = append(f.udp, u), append(f.tcp, t)
		if u6, err := net.ListenPacket("udp6", "[::1]:"+p); err == nil {
			f.udp = append(f.udp, u6)
		}
		if t6, err := net.Listen("tcp6", "[::1]:"+p); err == nil {
			f.tcp = append(f.tcp, t6)
		}
		for _, pc := range f.udp {
			go f.serveUDP(pc)
		}
		for _, ln := range f.tcp {
			go f.serveTCP(ln)
		}
		return port, nil
	}
	return 0, last
}

// Close stops the listeners.
func (f *Forwarder) Close() {
	for _, u := range f.udp {
		u.Close()
	}
	for _, t := range f.tcp {
		t.Close()
	}
	f.Flush()
}

func (f *Forwarder) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // e.g. an ICMP error reported on the socket
		}
		if f.n.Load() >= maxParallel {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		f.n.Add(1)
		go func() {
			defer f.n.Add(-1)
			if r := f.AnswerUDP(q); r != nil {
				pc.WriteTo(r, from)
			}
		}()
	}
}

// AnswerUDP answers a query and fits the reply into the client's UDP size.
func (f *Forwarder) AnswerUDP(query []byte) []byte {
	var q dns.Msg
	if q.Unpack(query) != nil {
		return nil
	}
	m, err := f.Resolve(context.Background(), &q)
	if err != nil {
		m = new(dns.Msg)
		m.SetRcode(&q, dns.RcodeServerFailure)
	}
	size := dns.MinMsgSize
	if o := q.IsEdns0(); o != nil {
		size = max(size, int(o.UDPSize()))
	}
	m.Truncate(size)
	r, err := m.Pack()
	if err != nil {
		return nil
	}
	return r
}

func (f *Forwarder) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go f.ServeConn(c)
	}
}

// ServeConn answers DNS-over-TCP queries on c.
func (f *Forwarder) ServeConn(c net.Conn) {
	defer c.Close()
	for {
		c.SetReadDeadline(time.Now().Add(20 * time.Second))
		q, err := readFrame(c)
		if err != nil {
			return
		}
		r, err := f.Exchange(context.Background(), q)
		if err != nil {
			return
		}
		b := binary.BigEndian.AppendUint16(make([]byte, 0, len(r)+2), uint16(len(r)))
		if _, err := c.Write(append(b, r...)); err != nil {
			return
		}
	}
}

// PacketConn is an in-memory UDP association whose every datagram is answered
// as a DNS query, whatever server it was addressed to.
func (f *Forwarder) PacketConn() net.PacketConn {
	return &dnsConn{f: f, out: make(chan reply, 16), done: make(chan struct{})}
}

type reply struct {
	data []byte
	from net.Addr
}

type dnsConn struct {
	f    *Forwarder
	out  chan reply
	done chan struct{}
	once sync.Once

	mu    sync.Mutex
	timer *time.Timer
	dl    chan struct{}
}

func (d *dnsConn) WriteTo(p []byte, to net.Addr) (int, error) {
	q := append([]byte(nil), p...)
	go func() {
		if r := d.f.AnswerUDP(q); r != nil {
			select {
			case d.out <- reply{r, to}:
			case <-d.done:
			}
		}
	}()
	return len(p), nil
}

func (d *dnsConn) ReadFrom(p []byte) (int, net.Addr, error) {
	d.mu.Lock()
	dl := d.dl
	d.mu.Unlock()
	select {
	case r := <-d.out:
		return copy(p, r.data), r.from, nil
	case <-d.done:
		return 0, nil, net.ErrClosed
	case <-dl:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (d *dnsConn) SetReadDeadline(t time.Time) error {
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

func (d *dnsConn) Close() error                     { d.once.Do(func() { close(d.done) }); return nil }
func (d *dnsConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4zero} }
func (d *dnsConn) SetDeadline(t time.Time) error    { return d.SetReadDeadline(t) }
func (d *dnsConn) SetWriteDeadline(time.Time) error { return nil }
