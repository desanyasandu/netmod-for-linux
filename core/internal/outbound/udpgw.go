package outbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

// UDPGW is badvpn's protocol for carrying UDP over a TCP connection. Frames
// are a little-endian length, flags, a connection id, the remote address and
// the datagram.
const (
	udpgwKeepalive = 1 << 0
	udpgwRebind    = 1 << 1
	udpgwDNS       = 1 << 2
	udpgwIPv6      = 1 << 3

	udpgwMaxConns = 256 // badvpn-udpgw's default per client
	udpgwMTU      = 65535 - 32
)

type udpgwPool struct {
	dial   func(context.Context) (net.Conn, error)
	buffer int

	mu     sync.Mutex
	conn   net.Conn
	wmu    sync.Mutex
	flows  map[uint16]*udpgwFlow
	next   uint16
	closed bool
}

type udpgwFlow struct {
	id     uint16
	remote netip.AddrPort
	pc     *udpgwConn
	used   time.Time
	fresh  bool
}

func newUDPGW(dial func(context.Context) (net.Conn, error), buffer int) *udpgwPool {
	if buffer <= 0 {
		buffer = 64
	}
	return &udpgwPool{dial: dial, buffer: buffer, flows: map[uint16]*udpgwFlow{}}
}

func (g *udpgwPool) connect(ctx context.Context) (net.Conn, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, net.ErrClosed
	}
	if g.conn != nil {
		return g.conn, nil
	}
	c, err := g.dial(ctx)
	if err != nil {
		return nil, errors.Join(ErrNoUDP, err)
	}
	g.conn = c
	go g.readLoop(c)
	go g.keepalive(c)
	return c, nil
}

func (g *udpgwPool) open(ctx context.Context) (net.PacketConn, error) {
	if _, err := g.connect(ctx); err != nil {
		return nil, err
	}
	return &udpgwConn{g: g, in: make(chan udpgwPacket, g.buffer), done: make(chan struct{}), byAddr: map[netip.AddrPort]*udpgwFlow{}, deadline: make(chan struct{})}, nil
}

func (g *udpgwPool) drop(c net.Conn) {
	c.Close()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.conn == c {
		g.conn = nil
		for _, f := range g.flows { // a new server connection knows none of them
			f.fresh = true
		}
	}
}

func (g *udpgwPool) close() {
	g.mu.Lock()
	g.closed = true
	c := g.conn
	g.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

func (g *udpgwPool) keepalive(c net.Conn) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for range t.C {
		if g.write(c, []byte{3, 0, udpgwKeepalive, 0, 0}) != nil {
			return
		}
	}
}

func (g *udpgwPool) write(c net.Conn, frame []byte) error {
	g.wmu.Lock()
	defer g.wmu.Unlock()
	_, err := c.Write(frame)
	return err
}

func (g *udpgwPool) readLoop(c net.Conn) {
	defer g.drop(c)
	br := bufio.NewReaderSize(c, 64<<10)
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		b := make([]byte, binary.LittleEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		if len(b) < 3 || b[0]&udpgwKeepalive != 0 {
			continue
		}
		id := binary.LittleEndian.Uint16(b[1:])
		skip := 3 + 4 + 2
		if b[0]&udpgwIPv6 != 0 {
			skip = 3 + 16 + 2
		}
		if len(b) < skip {
			continue
		}
		g.mu.Lock()
		f := g.flows[id]
		if f != nil {
			f.used = time.Now()
		}
		g.mu.Unlock()
		if f == nil {
			continue
		}
		select {
		case f.pc.in <- udpgwPacket{b[skip:], net.UDPAddrFromAddrPort(f.remote)}:
		default: // receiver is too slow; UDP may drop
		}
	}
}

// flow returns the connection id for one association and remote address,
// recycling the least recently used id when all are taken.
func (g *udpgwPool) flow(pc *udpgwConn, remote netip.AddrPort) (f *udpgwFlow, rebind bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if f = pc.byAddr[remote]; f == nil {
		f = &udpgwFlow{remote: remote, pc: pc, fresh: true}
		if len(g.flows) < udpgwMaxConns {
			for g.flows[g.next] != nil {
				g.next = (g.next + 1) % udpgwMaxConns
			}
			f.id = g.next
			g.next = (g.next + 1) % udpgwMaxConns
		} else {
			var old *udpgwFlow
			for _, x := range g.flows {
				if old == nil || x.used.Before(old.used) {
					old = x
				}
			}
			delete(old.pc.byAddr, old.remote)
			f.id = old.id
		}
		g.flows[f.id] = f
		pc.byAddr[remote] = f
	}
	f.used = time.Now()
	rebind, f.fresh = f.fresh, false
	return f, rebind
}

type udpgwPacket struct {
	data []byte
	from *net.UDPAddr
}

type udpgwConn struct {
	g      *udpgwPool
	in     chan udpgwPacket
	done   chan struct{}
	once   sync.Once
	byAddr map[netip.AddrPort]*udpgwFlow // guarded by g.mu

	dmu      sync.Mutex
	timer    *time.Timer
	deadline chan struct{}
}

func (c *udpgwConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("udpgw: need a UDP address")
	}
	if len(p) > udpgwMTU {
		return 0, errors.New("udpgw: datagram too large")
	}
	ap := ua.AddrPort()
	ap = netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := c.g.connect(ctx)
	if err != nil {
		return 0, err
	}
	f, rebind := c.g.flow(c, ap)
	var flags byte
	if rebind {
		flags |= udpgwRebind
	}
	if ap.Addr().Is6() {
		flags |= udpgwIPv6
	}
	ip := ap.Addr().AsSlice()
	b := make([]byte, 2, 2+3+len(ip)+2+len(p))
	b = append(b, flags)
	b = binary.LittleEndian.AppendUint16(b, f.id)
	b = append(b, ip...)
	b = binary.BigEndian.AppendUint16(b, ap.Port())
	b = append(b, p...)
	binary.LittleEndian.PutUint16(b, uint16(len(b)-2))
	if err := c.g.write(conn, b); err != nil {
		c.g.drop(conn)
		return 0, err
	}
	return len(p), nil
}

func (c *udpgwConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.dmu.Lock()
	dl := c.deadline
	c.dmu.Unlock()
	select {
	case pkt := <-c.in:
		return copy(p, pkt.data), pkt.from, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	case <-dl:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *udpgwConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.g.mu.Lock()
		for _, f := range c.byAddr {
			if c.g.flows[f.id] == f {
				delete(c.g.flows, f.id)
			}
		}
		c.g.mu.Unlock()
	})
	return nil
}

func (c *udpgwConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero} }

func (c *udpgwConn) SetReadDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
	ch := make(chan struct{})
	c.deadline = ch
	if !t.IsZero() {
		c.timer = time.AfterFunc(time.Until(t), func() { close(ch) })
	}
	return nil
}

func (c *udpgwConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *udpgwConn) SetWriteDeadline(time.Time) error { return nil }
