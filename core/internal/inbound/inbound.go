// Package inbound is the local proxy. One port serves SOCKS5 (with UDP),
// SOCKS4a and HTTP.
package inbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Backend carries the proxied traffic.
type Backend interface {
	Dial(ctx context.Context, address string) (net.Conn, error)
	ListenPacket(ctx context.Context) (net.PacketConn, error)
	LookupIP(ctx context.Context, host string) (netip.Addr, error)
	// DNSPacket answers datagrams sent to port 53.
	DNSPacket() net.PacketConn
}

// Server is a running local proxy.
type Server struct {
	ln net.Listener
	b  Backend
	tr *http.Transport

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

const (
	dialTimeout    = 20 * time.Second
	handshakeLimit = 15 * time.Second
	udpIdle        = 2 * time.Minute
)

// Listen starts the proxy on addr.
func Listen(addr string, b Backend) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{ln: ln, b: b, conns: map[net.Conn]struct{}{}}
	s.tr = &http.Transport{
		DialContext:           func(ctx context.Context, _, a string) (net.Conn, error) { return b.Dial(ctx, a) },
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	go s.serve()
	return s, nil
}

// Addr is the address the proxy listens on.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Close stops the proxy and its connections.
func (s *Server) Close() {
	s.ln.Close()
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.tr.CloseIdleConnections()
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		s.mu.Lock()
		if s.closed {
			c.Close()
		} else {
			s.conns[c] = struct{}{}
			go func() {
				defer func() {
					c.Close()
					s.mu.Lock()
					delete(s.conns, c)
					s.mu.Unlock()
				}()
				s.handle(c)
			}()
		}
		s.mu.Unlock()
	}
}

type conn struct {
	net.Conn
	r *bufio.Reader
}

func (c *conn) Read(p []byte) (int, error) { return c.r.Read(p) }

func (s *Server) handle(raw net.Conn) {
	c := &conn{raw, bufio.NewReader(raw)}
	c.SetDeadline(time.Now().Add(handshakeLimit))
	b, err := c.r.Peek(1)
	if err != nil {
		return
	}
	switch b[0] {
	case 5:
		s.socks5(c)
	case 4:
		s.socks4(c)
	default:
		s.http(c)
	}
}

func (s *Server) dial(addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	return s.b.Dial(ctx, addr)
}

// Pipe copies both ways until both directions are done.
func Pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	one := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if w, ok := dst.(interface{ CloseWrite() error }); ok && w.CloseWrite() == nil {
			return
		}
		dst.Close()
	}
	go one(a, b)
	go one(b, a)
	wg.Wait()
}

// CloseWrite passes a half-close on to the TCP connection.
func (c *conn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (s *Server) relay(c *conn, up net.Conn) {
	defer up.Close()
	c.SetDeadline(time.Time{})
	Pipe(c, up)
}

func readN(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// readAddr reads a SOCKS5 address: type, host, port.
func readAddr(r io.Reader) (host string, port int, err error) {
	t, err := readN(r, 1)
	if err != nil {
		return "", 0, err
	}
	n := 0
	switch t[0] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		l, err := readN(r, 1)
		if err != nil {
			return "", 0, err
		}
		n = int(l[0])
	default:
		return "", 0, errors.New("socks: unknown address type")
	}
	b, err := readN(r, n+2)
	if err != nil {
		return "", 0, err
	}
	if t[0] == 3 {
		host = string(b[:n])
	} else {
		ip, _ := netip.AddrFromSlice(b[:n])
		host = ip.Unmap().String()
	}
	return host, int(binary.BigEndian.Uint16(b[n:])), nil
}

func (s *Server) socks5(c *conn) {
	h, err := readN(c, 2)
	if err != nil {
		return
	}
	if _, err := readN(c, int(h[1])); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req, err := readN(c, 3)
	if err != nil {
		return
	}
	host, port, err := readAddr(c)
	if err != nil {
		return
	}
	reply := func(code byte, a net.Addr) error {
		ap := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		if a != nil {
			if p, err := netip.ParseAddrPort(a.String()); err == nil {
				ap = netip.AddrPortFrom(p.Addr().Unmap().WithZone(""), p.Port())
			}
		}
		_, err := c.Write(append([]byte{5, code, 0}, encodeAddr(ap)...))
		return err
	}
	switch req[1] {
	case 1: // CONNECT
		up, err := s.dial(net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			reply(5, nil)
			return
		}
		if reply(0, nil) != nil {
			up.Close()
			return
		}
		s.relay(c, up)
	case 3: // UDP ASSOCIATE
		s.associate(c, reply)
	default:
		reply(7, nil)
	}
}

func encodeAddr(ap netip.AddrPort) []byte {
	t := byte(1)
	if ap.Addr().Is6() {
		t = 4
	}
	b := append([]byte{t}, ap.Addr().AsSlice()...)
	return binary.BigEndian.AppendUint16(b, ap.Port())
}

// associate relays UDP for as long as the TCP connection stays open.
func (s *Server) associate(c *conn, reply func(byte, net.Addr) error) {
	host, _, _ := net.SplitHostPort(c.LocalAddr().String())
	pc, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
	if err != nil {
		reply(1, nil)
		return
	}
	defer pc.Close()
	if reply(0, pc.LocalAddr()) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	go func() {
		io.Copy(io.Discard, c)
		pc.Close()
	}()

	var (
		client     net.Addr
		clientIP   = c.RemoteAddr().(*net.TCPAddr).IP
		tunnel     net.PacketConn
		dnsAnswers net.PacketConn
	)
	defer func() {
		if tunnel != nil {
			tunnel.Close()
		}
		if dnsAnswers != nil {
			dnsAnswers.Close()
		}
	}()
	back := func(from net.PacketConn, to net.Addr) {
		buf := make([]byte, 65535)
		for {
			from.SetReadDeadline(time.Now().Add(udpIdle))
			n, a, err := from.ReadFrom(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue // the association lives as long as its TCP connection
				}
				return
			}
			ua, ok := a.(*net.UDPAddr)
			if !ok {
				continue
			}
			ap := ua.AddrPort()
			ap = netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
			pc.WriteTo(append(append([]byte{0, 0, 0}, encodeAddr(ap)...), buf[:n]...), to)
		}
	}
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !from.(*net.UDPAddr).IP.Equal(clientIP) || n < 4 || buf[2] != 0 {
			continue // someone else, or a fragment
		}
		if client == nil {
			client = from
		} else if client.String() != from.String() {
			continue
		}
		r := strings.NewReader(string(buf[3:n]))
		host, port, err := readAddr(r)
		if err != nil {
			continue
		}
		data := buf[n-r.Len() : n]
		if port == 53 {
			if dnsAnswers == nil {
				dnsAnswers = s.b.DNSPacket()
				go back(dnsAnswers, client)
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				ip = netip.IPv4Unspecified()
			}
			dnsAnswers.WriteTo(data, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 53)))
			continue
		}
		if tunnel == nil {
			ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
			tunnel, err = s.b.ListenPacket(ctx)
			cancel()
			if err != nil {
				return
			}
			go back(tunnel, client)
		}
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		ip, err := s.b.LookupIP(ctx, host)
		cancel()
		if err != nil {
			continue
		}
		tunnel.WriteTo(data, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))))
	}
}

func (s *Server) socks4(c *conn) {
	h, err := readN(c, 8)
	if err != nil {
		return
	}
	readStr := func() (string, error) {
		b, err := c.r.ReadSlice(0)
		if err != nil {
			return "", err
		}
		return string(b[:len(b)-1]), nil
	}
	if _, err := readStr(); err != nil {
		return
	}
	host := net.IP(h[4:8]).String()
	if h[4] == 0 && h[5] == 0 && h[6] == 0 && h[7] != 0 { // SOCKS4a
		if host, err = readStr(); err != nil {
			return
		}
	}
	if h[1] != 1 {
		c.Write([]byte{0, 91, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := s.dial(net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(h[2:])))))
	if err != nil {
		c.Write([]byte{0, 91, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := c.Write([]byte{0, 90, 0, 0, 0, 0, 0, 0}); err != nil {
		up.Close()
		return
	}
	s.relay(c, up)
}

func (s *Server) http(c *conn) {
	for {
		req, err := http.ReadRequest(c.r)
		if err != nil {
			return
		}
		if req.Method == http.MethodConnect {
			host := req.Host
			if _, _, err := net.SplitHostPort(host); err != nil {
				host = net.JoinHostPort(strings.Trim(host, "[]"), "443")
			}
			up, err := s.dial(host)
			if err != nil {
				io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
				up.Close()
				return
			}
			s.relay(c, up)
			return
		}
		c.SetDeadline(time.Time{})
		if !req.URL.IsAbs() || req.URL.Scheme != "http" {
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 31\r\n\r\nThis port is a SOCKS/HTTP proxy")
			return
		}
		closeAfter := req.Close || strings.EqualFold(req.Header.Get("Proxy-Connection"), "close")
		req.RequestURI = ""
		upgrade := req.Header.Get("Upgrade")
		for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Keep-Alive", "Te", "Trailer"} {
			req.Header.Del(h)
		}
		if upgrade != "" {
			req.Header.Set("Connection", "Upgrade")
		}
		if req.Header.Get("User-Agent") == "" {
			req.Header.Set("User-Agent", "") // do not add Go's
		}
		resp, err := s.tr.RoundTrip(req)
		if err != nil {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			up, ok := resp.Body.(io.ReadWriteCloser)
			if !ok {
				return
			}
			defer up.Close()
			resp.Body = nil
			if resp.Write(c) != nil {
				return
			}
			go func() { io.Copy(up, c); up.Close() }()
			io.Copy(c, up)
			return
		}
		resp.Header.Del("Connection")
		if resp.ContentLength < 0 && req.ProtoMinor == 0 {
			closeAfter = true
		} else if resp.ContentLength < 0 {
			resp.TransferEncoding = []string{"chunked"}
		}
		resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
		resp.Close = closeAfter
		err = resp.Write(c)
		resp.Body.Close()
		if err != nil || closeAfter {
			return
		}
	}
}
