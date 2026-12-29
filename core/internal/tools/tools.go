// Package tools implements the network tools of the app.
package tools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"netmod/core/internal/netx"
)

// UserAgent identifies the app to the services the tools call.
const UserAgent = "netmod-linux/1.0"

// Dial opens a connection the way the tool should: through the tunnel when
// one is up, directly otherwise.
type Dial func(ctx context.Context, address string) (net.Conn, error)

// Direct dials outside any tunnel.
func Direct(ctx context.Context, address string) (net.Conn, error) {
	return netx.Dial(ctx, "tcp", address)
}

// Client returns an HTTP client on top of d that keeps no connections open.
func Client(d Dial, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext:       func(ctx context.Context, _, a string) (net.Conn, error) { return d(ctx, a) },
		DisableKeepAlives: true, TLSHandshakeTimeout: timeout, ForceAttemptHTTP2: true,
	}}
}

func getJSON(ctx context.Context, c *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return errors.New(resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// IPInfo is the answer of What's My IP.
type IPInfo struct {
	IP          string  `json:"ip"`
	IPv6        string  `json:"ipv6"`
	Org         string  `json:"org"`
	ASN         string  `json:"asn"`
	Continent   string  `json:"continent"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region"`
	City        string  `json:"city"`
	Postal      string  `json:"postal"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
}

// MyIP looks up the public address and its location.
func MyIP(ctx context.Context, d Dial) (*IPInfo, error) {
	c := Client(d, 12*time.Second)
	v6 := make(chan string, 1)
	go func() {
		var r struct{ IP string }
		getJSON(ctx, Client(d, 4*time.Second), "https://api6.ipify.org/?format=json", &r)
		v6 <- r.IP
	}()
	info, err := ipwho(ctx, c)
	if err != nil {
		var err2 error
		if info, err2 = ipapi(ctx, c); err2 != nil {
			return nil, fmt.Errorf("IP lookup failed: %w", err)
		}
	}
	if s := <-v6; strings.Contains(s, ":") {
		info.IPv6 = s
	}
	return info, nil
}

func ipwho(ctx context.Context, c *http.Client) (*IPInfo, error) {
	var r struct {
		IP          string
		Success     bool
		Message     string
		Continent   string
		Country     string
		CountryCode string `json:"country_code"`
		Region      string
		City        string
		Postal      string
		Latitude    float64
		Longitude   float64
		Connection  struct {
			ASN int
			Org string
			ISP string
		}
	}
	if err := getJSON(ctx, c, "https://ipwho.is/", &r); err != nil {
		return nil, err
	}
	if !r.Success {
		return nil, errors.New(r.Message)
	}
	org := r.Connection.Org
	if org == "" {
		org = r.Connection.ISP
	}
	return &IPInfo{IP: r.IP, Org: org, ASN: strconv.Itoa(r.Connection.ASN), Continent: r.Continent, Country: r.Country, CountryCode: r.CountryCode,
		Region: r.Region, City: r.City, Postal: r.Postal, Lat: r.Latitude, Lon: r.Longitude}, nil
}

func ipapi(ctx context.Context, c *http.Client) (*IPInfo, error) {
	var r struct {
		Status, Message, Continent, Country, CountryCode, RegionName, City, Zip, ISP, Org, AS, Query string
		Lat, Lon                                                                                     float64
	}
	if err := getJSON(ctx, c, "http://ip-api.com/json/?fields=status,message,continent,country,countryCode,regionName,city,zip,lat,lon,isp,org,as,query", &r); err != nil {
		return nil, err
	}
	if r.Status != "success" {
		return nil, errors.New(r.Message)
	}
	org := r.Org
	if org == "" {
		org = r.ISP
	}
	asn, _, _ := strings.Cut(strings.TrimPrefix(r.AS, "AS"), " ")
	return &IPInfo{IP: r.Query, Org: org, ASN: asn, Continent: r.Continent, Country: r.Country, CountryCode: r.CountryCode, Region: r.RegionName,
		City: r.City, Postal: r.Zip, Lat: r.Lat, Lon: r.Lon}, nil
}

// Map renders an OpenStreetMap image centred on a position, as PNG.
func Map(ctx context.Context, d Dial, lat, lon float64, zoom, w, h int) ([]byte, error) {
	if zoom < 1 || zoom > 16 || w < 64 || h < 64 || w > 1600 || h > 1200 || math.Abs(lat) > 85 {
		return nil, errors.New("map: invalid view")
	}
	n := math.Exp2(float64(zoom))
	rad := lat * math.Pi / 180
	cx := (lon + 180) / 360 * n * 256
	cy := (1 - math.Log(math.Tan(rad)+1/math.Cos(rad))/math.Pi) / 2 * n * 256
	left, top := int(cx)-w/2, int(cy)-h/2
	out := image.NewRGBA(image.Rect(0, 0, w, h))
	c := Client(d, 15*time.Second)
	c.Transport.(*http.Transport).DisableKeepAlives = false
	defer c.CloseIdleConnections()

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		last error
		got  int
	)
	floor := func(a int) int { return int(math.Floor(float64(a) / 256)) }
	for ty := floor(top); ty*256 < top+h; ty++ {
		for tx := floor(left); tx*256 < left+w; tx++ {
			if ty < 0 || ty >= int(n) {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				wrapped := ((tx % int(n)) + int(n)) % int(n)
				img, err := tile(ctx, c, zoom, wrapped, ty)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					last = err
					return
				}
				got++
				at := image.Pt(tx*256-left, ty*256-top)
				draw.Draw(out, image.Rectangle{Min: at, Max: at.Add(image.Pt(256, 256))}, img, image.Point{}, draw.Src)
			}()
		}
	}
	wg.Wait()
	if got == 0 {
		return nil, last
	}
	var b bytes.Buffer
	err := png.Encode(&b, out)
	return b.Bytes(), err
}

func tile(ctx context.Context, c *http.Client, z, x, y int) (image.Image, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://tile.openstreetmap.org/%d/%d/%d.png", z, x, y), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("map: " + resp.Status)
	}
	return png.Decode(io.LimitReader(resp.Body, 4<<20))
}

// HostToIP lists the addresses of host, or the names of an address.
func HostToIP(ctx context.Context, d Dial, server, host string) (v4, v6, names []string, err error) {
	host = CleanHost(host)
	if host == "" {
		return nil, nil, nil, errors.New("enter a host name")
	}
	ask := func(name string, t uint16) ([]dns.RR, error) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		c, err := d(ctx, netx.WithPort(server, "53"))
		if err != nil {
			return nil, err
		}
		defer c.Close()
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), t)
		dc := &dns.Conn{Conn: streamConn{c}}
		if err := dc.WriteMsg(q); err != nil {
			return nil, err
		}
		m, err := dc.ReadMsg()
		if err != nil {
			return nil, err
		}
		if m.Rcode != dns.RcodeSuccess {
			if m.Rcode == dns.RcodeNameError {
				return nil, errors.New("no such host")
			}
			return nil, errors.New(dns.RcodeToString[m.Rcode])
		}
		return m.Answer, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		rev, err := dns.ReverseAddr(ip.String())
		if err != nil {
			return nil, nil, nil, err
		}
		rrs, err := ask(rev, dns.TypePTR)
		for _, rr := range rrs {
			if p, ok := rr.(*dns.PTR); ok {
				names = append(names, strings.TrimSuffix(p.Ptr, "."))
			}
		}
		return nil, nil, names, err
	}
	a, err := ask(host, dns.TypeA)
	if err != nil {
		return nil, nil, nil, err
	}
	aaaa, _ := ask(host, dns.TypeAAAA)
	for _, rr := range append(a, aaaa...) {
		switch r := rr.(type) {
		case *dns.A:
			v4 = append(v4, r.A.String())
		case *dns.AAAA:
			v6 = append(v6, r.AAAA.String())
		}
	}
	return v4, v6, nil, nil
}

// streamConn hides extra methods so that miekg/dns uses TCP framing.
type streamConn struct{ net.Conn }

// CleanHost extracts the host from whatever the user typed.
func CleanHost(s string) string {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			return u.Hostname()
		}
	}
	s, _, _ = strings.Cut(s, "/")
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

// CheckRequest configures the host checker.
type CheckRequest struct {
	URL       string `json:"url"`
	Method    string `json:"method"`
	ProxyHost string `json:"proxy_host"`
	ProxyPort int    `json:"proxy_port"`
	SNI       string `json:"sni"` // SNI spoof check when set
	Payload   string `json:"payload"`
}

// HostCheck sends one request and reports the raw response header.
func HostCheck(ctx context.Context, d Dial, r CheckRequest, report func(string)) error {
	raw := strings.TrimSpace(r.URL)
	if raw == "" {
		return errors.New("enter a URL or host name")
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("not a valid URL")
	}
	method := strings.ToUpper(r.Method)
	if method == "" {
		method = "GET"
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	target := net.JoinHostPort(u.Hostname(), port)
	via, addr := "direct connection", target
	if r.ProxyHost != "" {
		if r.ProxyPort < 1 || r.ProxyPort > 65535 {
			return errors.New("enter the proxy port")
		}
		addr = net.JoinHostPort(CleanHost(r.ProxyHost), strconv.Itoa(r.ProxyPort))
		via = "HTTP proxy " + addr
	}
	report(fmt.Sprintf("Requesting to %s with %s method %s", u.Hostname(), via, method))
	start := time.Now()
	c, err := d(ctx, addr)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()

	path := u.RequestURI()
	if u.Scheme == "https" || method == "CONNECT" {
		if r.ProxyHost != "" {
			fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
			br := bufio.NewReader(c)
			status, err := printHeader(br, report)
			if err != nil {
				return err
			}
			if method == "CONNECT" || !strings.Contains(status, " 200") {
				return nil
			}
		}
	}
	if u.Scheme == "https" {
		sni := u.Hostname()
		if r.SNI != "" {
			sni = CleanHost(r.SNI)
		}
		t := tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
		if err := t.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("TLS with SNI %s failed: %w", sni, err)
		}
		st := t.ConnectionState()
		report(fmt.Sprintf("TLS: %s, %s, SNI %s", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite), sni))
		reportCert(st, sni, report)
		c = t
	} else if r.ProxyHost != "" && method != "CONNECT" {
		path = "http://" + u.Host + u.RequestURI()
	}
	if method == "CONNECT" {
		path = target
	}
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", method, path, u.Host)
	if _, err := printHeader(bufio.NewReader(c), report); err != nil {
		return err
	}
	report(fmt.Sprintf("Finished in %d ms", time.Since(start).Milliseconds()))
	return nil
}

func reportCert(st tls.ConnectionState, sni string, report func(string)) {
	if len(st.PeerCertificates) == 0 {
		return
	}
	leaf := st.PeerCertificates[0]
	pool := x509.NewCertPool()
	for _, i := range st.PeerCertificates[1:] {
		pool.AddCert(i)
	}
	name := leaf.Subject.CommonName
	if name == "" && len(leaf.DNSNames) > 0 {
		name = leaf.DNSNames[0]
	}
	verdict := "valid for this SNI"
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: sni, Intermediates: pool}); err != nil {
		verdict = "not valid for this SNI"
	}
	report(fmt.Sprintf("Certificate: %s, issued by %s (%s)", name, leaf.Issuer.CommonName, verdict))
}

func printHeader(br *bufio.Reader, report func(string)) (status string, err error) {
	for total := 0; total < 64<<10; {
		line, err := br.ReadString('\n')
		total += len(line)
		line = strings.TrimRight(line, "\r\n")
		if status == "" && line != "" {
			status = line
			report("Response: " + line)
		} else if line != "" {
			report(line)
		}
		if err != nil {
			if status == "" {
				return "", errors.New("no response: " + err.Error())
			}
			return status, nil
		}
		if line == "" && status != "" {
			return status, nil
		}
	}
	return status, errors.New("the response header is too large")
}

// HTTPPing times one request, including connection setup.
func HTTPPing(ctx context.Context, d Dial, target string, timeout time.Duration) (ms int64, status string, err error) {
	if !strings.Contains(target, "://") {
		target = "http://" + strings.TrimSpace(target)
	}
	req, err := http.NewRequestWithContext(ctx, "HEAD", target, nil)
	if err != nil || req.URL.Hostname() == "" {
		return 0, "", errors.New("not a valid URL")
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	c := Client(d, timeout)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if errors.Is(err, context.DeadlineExceeded) {
			err = errors.New("timed out")
		}
		return 0, "", err
	}
	resp.Body.Close()
	return max(time.Since(start).Milliseconds(), 1), resp.Status, nil
}

// PingURLs answer quickly from anywhere.
var PingURLs = []string{"http://cp.cloudflare.com/generate_204", "http://www.gstatic.com/generate_204"}

// Delay measures a tunnel's latency.
func Delay(ctx context.Context, d Dial, timeout time.Duration) (ms int64, err error) {
	for _, u := range PingURLs {
		if ms, _, err = HTTPPing(ctx, d, u, timeout); err == nil {
			return ms, nil
		}
	}
	return 0, err
}

var stunServers = []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}

// UDPCheck asks a STUN server for this side's UDP address.
func UDPCheck(ctx context.Context, listen func(context.Context) (net.PacketConn, error), lookup func(context.Context, string) (netip.Addr, error)) (addr string, ms int64, err error) {
	for _, s := range stunServers {
		if addr, ms, err = stun(ctx, s, listen, lookup); err == nil {
			return addr, ms, nil
		}
	}
	return "", 0, err
}

func stun(ctx context.Context, server string, listen func(context.Context) (net.PacketConn, error), lookup func(context.Context, string) (netip.Addr, error)) (string, int64, error) {
	host, port, _ := net.SplitHostPort(server)
	ip, err := lookup(ctx, host)
	if err != nil {
		return "", 0, err
	}
	pc, err := listen(ctx)
	if err != nil {
		return "", 0, err
	}
	defer pc.Close()
	pn, _ := strconv.Atoi(port)
	to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(pn)))
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req, 1)
	binary.BigEndian.PutUint32(req[4:], 0x2112A442)
	rand.Read(req[8:])
	buf := make([]byte, 1500)
	for try := 0; try < 3; try++ {
		start := time.Now()
		if _, err := pc.WriteTo(req, to); err != nil {
			return "", 0, err
		}
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return "", 0, err
		}
		if a := parseSTUN(buf[:n], req[8:20]); a != "" {
			return a, max(time.Since(start).Milliseconds(), 1), nil
		}
	}
	return "", 0, errors.New("no UDP reply")
}

func parseSTUN(b, tid []byte) string {
	if len(b) < 20 || !bytes.Equal(b[8:20], tid) {
		return ""
	}
	for p := b[20:]; len(p) >= 4; {
		t, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		if len(p) < 4+l {
			return ""
		}
		v := p[4 : 4+l]
		if (t == 0x0020 || t == 0x0001) && l >= 8 {
			port := binary.BigEndian.Uint16(v[2:])
			ip := append([]byte(nil), v[4:]...)
			if t == 0x0020 {
				port ^= 0x2112
				for i := range ip {
					ip[i] ^= b[4+i]
				}
			}
			if a, ok := netip.AddrFromSlice(ip); ok {
				return netip.AddrPortFrom(a, port).String()
			}
		}
		if p = p[4+l:]; l%4 != 0 {
			if len(p) < 4-l%4 {
				return ""
			}
			p = p[4-l%4:]
		}
	}
	return ""
}

// Base64 is a shorthand for sending images to the user interface.
func Base64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
