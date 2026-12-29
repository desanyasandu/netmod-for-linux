package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/proxy"

	"netmod/core/internal/netx"
	"netmod/core/internal/payload"
	"netmod/core/internal/profile"
)

// dialChain opens the byte stream that SSH (or OpenVPN) runs over:
//
//	TCP -> [proxy] -> [TLS] -> [payload]
//
// Without TLS the payload goes to the proxy itself, which is what payloads are
// written for. With TLS the proxy first gets a plain CONNECT and the payload is
// sent inside TLS.
func dialChain(ctx context.Context, server string, port int, opt *profile.SSHOpt, o Options, base func(context.Context) (net.Conn, error)) (_ net.Conn, err error) {
	target := net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port))
	var conn net.Conn
	defer func() {
		if err != nil && conn != nil {
			conn.Close()
		}
	}()

	stop := func() bool { return true }
	guard := func(c net.Conn) {
		stop()
		stop = context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	}
	defer func() {
		stop()
		if err != nil && ctx.Err() != nil {
			err = fmt.Errorf("timed out: %w", err)
		}
	}()

	hasPayload := strings.TrimSpace(opt.Payload) != ""
	payloadToProxy := opt.ProxyType == "http" && hasPayload && !opt.TLS

	switch {
	case base != nil:
		if conn, err = base(ctx); err != nil {
			return nil, err
		}
		guard(conn)
	case opt.ProxyType == "":
		o.logf("Connecting to %s", target)
		if conn, err = netx.Dial(ctx, "tcp", target); err != nil {
			return nil, err
		}
		guard(conn)
	default:
		paddr := net.JoinHostPort(strings.Trim(opt.ProxyHost, "[]"), strconv.Itoa(opt.ProxyPort))
		o.logf("Connecting to %s proxy %s", strings.ToUpper(opt.ProxyType), paddr)
		if conn, err = netx.Dial(ctx, "tcp", paddr); err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		guard(conn)
		switch {
		case opt.ProxyType == "socks5":
			var auth *proxy.Auth
			if opt.ProxyUser != "" {
				auth = &proxy.Auth{User: opt.ProxyUser, Password: opt.ProxyPass}
			}
			d, derr := proxy.SOCKS5("tcp", paddr, auth, fixedDialer{conn})
			if derr != nil {
				return nil, derr
			}
			c, derr := d.Dial("tcp", target)
			if derr != nil {
				return nil, fmt.Errorf("SOCKS5 proxy: %w", derr)
			}
			conn = c
		case !payloadToProxy:
			if conn, err = httpConnect(conn, target, opt.ProxyUser, opt.ProxyPass); err != nil {
				return nil, err
			}
		}
	}

	if opt.TLS {
		sni := opt.SNI
		if sni == "" {
			sni = server
		}
		o.logf("Starting TLS, SNI %s", sni)
		tc, desc, terr := wrapTLS(ctx, conn, sni, opt.TLSVersion, opt.Fingerprint)
		if terr != nil {
			return nil, fmt.Errorf("TLS: %w", terr)
		}
		o.logf("TLS established: %s", desc)
		conn = tc
		guard(conn)
	}

	if hasPayload {
		sni := opt.SNI
		if sni == "" {
			sni = server
		}
		v := payload.Vars{Host: strings.Trim(server, "[]"), Port: strconv.Itoa(port), SNI: sni, UserAgent: opt.UserAgent, ProxyUser: opt.ProxyUser, ProxyPass: opt.ProxyPass}
		if opt.ProxyHost != "" {
			v.ProxyHost, v.ProxyPort = opt.ProxyHost, strconv.Itoa(opt.ProxyPort)
		}
		if conn, err = sendPayload(ctx, conn, opt, v, o); err != nil {
			return nil, err
		}
	}
	stop()
	return conn, nil
}

type fixedDialer struct{ c net.Conn }

func (f fixedDialer) Dial(string, string) (net.Conn, error) { return f.c, nil }

// bufConn is a connection with bytes already read off it.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func httpConnect(c net.Conn, target, user, pass string) (net.Conn, error) {
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if user != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		return c, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		return c, fmt.Errorf("proxy: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return c, fmt.Errorf("the proxy refused the connection: %s", resp.Status)
	}
	return &bufConn{c, br}, nil
}

var tlsVersions = map[string]uint16{"1.0": tls.VersionTLS10, "1.1": tls.VersionTLS11, "1.2": tls.VersionTLS12, "1.3": tls.VersionTLS13}

// wrapTLS starts TLS with a chosen SNI. The certificate is not checked: the
// SNI is usually not the server's own name. The SSH or OpenVPN session inside
// authenticates the server by itself.
func wrapTLS(ctx context.Context, c net.Conn, sni, version, fingerprint string) (net.Conn, string, error) {
	minV, maxV := uint16(tls.VersionTLS10), uint16(tls.VersionTLS13)
	if version != "" && version != "auto" {
		v, ok := tlsVersions[strings.TrimPrefix(strings.ToLower(version), "tls")]
		if !ok {
			return nil, "", fmt.Errorf("unknown TLS version %q", version)
		}
		minV, maxV = v, v
	}
	if id, ok := utlsIDs[strings.ToLower(fingerprint)]; ok {
		cfg := &utls.Config{ServerName: sni, InsecureSkipVerify: true}
		// A browser hello offers HTTP protocols; the tunnel is not HTTP/2.
		spec, err := utls.UTLSIdToSpec(id)
		if err != nil {
			return nil, "", err
		}
		for _, e := range spec.Extensions {
			if a, ok := e.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = []string{"http/1.1"}
			}
		}
		u := utls.UClient(c, cfg, utls.HelloCustom)
		if err := u.ApplyPreset(&spec); err != nil {
			return nil, "", err
		}
		if err := u.HandshakeContext(ctx); err != nil {
			return nil, "", err
		}
		st := u.ConnectionState()
		return u, tls.VersionName(st.Version) + " " + tls.CipherSuiteName(st.CipherSuite), nil
	}
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true, MinVersion: minV, MaxVersion: maxV}
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		cfg.CipherSuites = append(cfg.CipherSuites, s.ID)
	}
	t := tls.Client(c, cfg)
	if err := t.HandshakeContext(ctx); err != nil {
		return nil, "", err
	}
	st := t.ConnectionState()
	return t, tls.VersionName(st.Version) + " " + tls.CipherSuiteName(st.CipherSuite), nil
}

var utlsIDs = map[string]utls.ClientHelloID{
	"chrome": utls.HelloChrome_Auto, "firefox": utls.HelloFirefox_Auto, "safari": utls.HelloSafari_Auto,
	"ios": utls.HelloIOS_Auto, "edge": utls.HelloEdge_Auto, "android": utls.HelloAndroid_11_OkHttp,
}

func sendPayload(ctx context.Context, c net.Conn, opt *profile.SSHOpt, v payload.Vars, o Options) (net.Conn, error) {
	chunks := payload.Expand(opt.Payload, v)
	for _, ch := range chunks {
		if ch.Delay > 0 {
			select {
			case <-time.After(ch.Delay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if _, err := c.Write(ch.Data); err != nil {
			return nil, fmt.Errorf("sending payload: %w", err)
		}
	}
	o.logf("Payload sent")
	return readResponses(c, opt.ResponsePosition, opt.ResponseReplacer, o)
}

var statusLine = regexp.MustCompile(`^HTTP/\d(?:\.\d)? +(\d{3})`)

// maxPreamble bounds what may arrive before the SSH banner.
const maxPreamble = 256 << 10

// readResponses consumes the HTTP responses a payload provokes.
//
// position 0 skips everything up to the SSH banner, however many responses
// come first. position n takes the stream to be raw right after response n.
func readResponses(c net.Conn, position int, replacer string, o Options) (net.Conn, error) {
	br := bufio.NewReaderSize(c, 16<<10)
	var last string
	ok := false
	seen, total := 0, 0

	report := func(line string) {
		seen++
		last = line
		m := statusLine.FindStringSubmatch(line)
		ok = m[1] == "101" || m[1][0] == '2'
		if !ok && replacer != "" {
			o.logf("Response: %s (replaced with %s)", line, replacer)
			ok = true
			return
		}
		o.logf("Response: %s", line)
	}
	fail := func(err error) error {
		if last != "" && !ok {
			return fmt.Errorf("the server answered %q and did not open the tunnel", last)
		}
		if errors.Is(err, io.EOF) {
			return errors.New("the server closed the connection after the payload")
		}
		return fmt.Errorf("waiting for the server's response: %w", err)
	}

	for {
		if head, err := br.Peek(4); err != nil {
			return nil, fail(err)
		} else if bytes.Equal(head, []byte("SSH-")) {
			return &bufConn{c, br}, nil
		}
		line, err := br.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, fail(err)
		}
		if total += len(line); total > maxPreamble {
			return nil, errors.New("the server sent something other than SSH")
		}
		if i := bytes.Index(line, []byte("SSH-2.0")); i > 0 {
			// The banner directly follows a body with no final line break.
			rest := append([]byte(nil), line[i:]...)
			return &bufConn{c, bufio.NewReader(io.MultiReader(bytes.NewReader(rest), br))}, nil
		}
		text := strings.TrimSpace(string(line))
		if !statusLine.MatchString(text) {
			continue
		}
		report(text)
		length, err := readHeaders(br)
		if err != nil {
			return nil, fail(err)
		}
		if position > 0 && seen >= position {
			return &bufConn{c, br}, nil
		}
		if seen == 1 && position == 0 && ok && length == 0 && br.Buffered() == 0 {
			// Some relays only open the SSH side once the client speaks, so do
			// not insist on seeing the banner first.
			return &lazyBanner{Conn: c, r: br, o: o}, nil
		}
	}
}

func readHeaders(br *bufio.Reader) (contentLength int, err error) {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			return contentLength, nil
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			contentLength, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
}

// lazyBanner skips further HTTP responses on the first Read.
type lazyBanner struct {
	net.Conn
	r    *bufio.Reader
	o    Options
	done bool
	err  error
}

func (l *lazyBanner) Read(p []byte) (int, error) {
	if !l.done {
		l.done = true
		head, err := l.r.Peek(4)
		if err == nil && !bytes.Equal(head, []byte("SSH-")) {
			var c net.Conn
			if c, l.err = readResponses(&bufConn{l.Conn, l.r}, 0, "", l.o); l.err == nil {
				switch t := c.(type) {
				case *bufConn:
					l.r = t.r
				case *lazyBanner:
					l.r = t.r
				}
			}
		}
	}
	if l.err != nil {
		return 0, l.err
	}
	return l.r.Read(p)
}
