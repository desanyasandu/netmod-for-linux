// Package rpc serves the user interface over stdin and stdout, one JSON object
// per line. Running as a child of the interface needs no socket that other
// users could reach, and the connection ends with the interface.
package rpc

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"sync"
	"time"

	xcore "github.com/xtls/xray-core/core"

	"netmod/core/internal/engine"
	"netmod/core/internal/hotspot"
	"netmod/core/internal/netx"
	"netmod/core/internal/outbound"
	"netmod/core/internal/payload"
	"netmod/core/internal/profile"
	"netmod/core/internal/tools"
	"netmod/core/internal/vpn"
)

// Version of the core.
var Version = "1.0.0"

type request struct {
	ID     int64           `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rpcError struct {
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

// Server handles requests.
type Server struct {
	out     *json.Encoder
	mu      sync.Mutex
	eng     *engine.Engine
	runDir  string
	pings   context.CancelFunc
	pingsMu sync.Mutex
	hot     bool
}

// Serve runs until in is closed.
func Serve(ctx context.Context, in io.Reader, out io.Writer, runDir string) {
	s := &Server{out: json.NewEncoder(out), runDir: runDir}
	s.out.SetEscapeHTML(false)
	s.eng = engine.New(runDir, engine.Events{
		Log:   func(m string) { s.event("log", m) },
		State: func(st engine.Status) { s.event("state", st) },
		HostKey: func(id, fp string) {
			s.event("host_key", map[string]string{"profile_id": id, "fingerprint": fp})
		},
	})
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(in)
		sc.Buffer(nil, 64<<20)
		for sc.Scan() {
			lines <- append([]byte(nil), sc.Bytes()...)
		}
	}()
	for {
		select {
		case <-ctx.Done():
		case b, ok := <-lines:
			if ok {
				var r request
				if err := json.Unmarshal(b, &r); err == nil {
					go s.handle(ctx, r)
				}
				continue
			}
		}
		break
	}
	s.eng.Stop()
	if s.hot {
		hotspot.Stop()
	}
}

func (s *Server) send(v any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.out.Encode(v)
}

func (s *Server) event(name string, data any) { s.send(map[string]any{"event": name, "data": data}) }

func (s *Server) handle(ctx context.Context, r request) {
	defer func() {
		if p := recover(); p != nil {
			fmt.Fprintf(os.Stderr, "panic in %s: %v\n%s", r.Method, p, debug.Stack())
			s.send(map[string]any{"id": r.ID, "error": rpcError{Message: "internal error: " + fmt.Sprint(p)}})
		}
	}()
	h, ok := methods[r.Method]
	if !ok {
		s.send(map[string]any{"id": r.ID, "error": rpcError{Message: "unknown method " + r.Method}})
		return
	}
	res, err := h(s, ctx, r.Params)
	if err != nil {
		e := rpcError{Message: err.Error()}
		if errors.Is(err, profile.ErrPassword) {
			e.Code = "password"
		}
		s.send(map[string]any{"id": r.ID, "error": e})
		return
	}
	s.send(map[string]any{"id": r.ID, "result": res})
}

type handlerFunc func(s *Server, ctx context.Context, params json.RawMessage) (any, error)

// typed adapts a function with a parameter struct.
func typed[P any](f func(s *Server, ctx context.Context, p P) (any, error)) handlerFunc {
	return func(s *Server, ctx context.Context, raw json.RawMessage) (any, error) {
		var p P
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, fmt.Errorf("bad parameters: %w", err)
			}
		}
		return f(s, ctx, p)
	}
}

type none struct{}

type described struct {
	*profile.Profile
	Label string `json:"label"`
}

func describe(ps []*profile.Profile) []described {
	out := make([]described, len(ps))
	for i, p := range ps {
		out[i] = described{p, p.Label()}
	}
	return out
}

// dial goes through the tunnel when one is up.
func (s *Server) dial() tools.Dial {
	if b, ok := s.eng.Active(); ok {
		return b.Dial
	}
	return tools.Direct
}

var methods map[string]handlerFunc

func init() {
	methods = map[string]handlerFunc{
		"info": typed(func(s *Server, _ context.Context, _ none) (any, error) {
			problem := ""
			if err := vpn.Check(); err != nil {
				problem = err.Error()
			}
			return map[string]any{"version": Version, "xray": xcore.Version(), "vpn_problem": problem, "defaults": engine.Defaults(), "keywords": payload.Keywords}, nil
		}),
		"status": typed(func(s *Server, _ context.Context, _ none) (any, error) { return s.eng.Status(), nil }),
		"connect": typed(func(s *Server, _ context.Context, p struct {
			Profile  *profile.Profile `json:"profile"`
			Settings json.RawMessage  `json:"settings"`
		}) (any, error) {
			if p.Profile == nil {
				return nil, errors.New("no profile")
			}
			st, err := settings(p.Settings)
			if err != nil {
				return nil, err
			}
			return true, s.eng.Start(p.Profile, st)
		}),
		"disconnect": typed(func(s *Server, _ context.Context, _ none) (any, error) { s.eng.Stop(); return true, nil }),

		"validate": typed(func(s *Server, _ context.Context, p struct {
			Profile *profile.Profile `json:"profile"`
		}) (any, error) {
			if p.Profile == nil {
				return nil, errors.New("no profile")
			}
			if err := p.Profile.Validate(); err != nil {
				return nil, err
			}
			if p.Profile.Type == profile.XrayJSON {
				if err := outbound.ValidateXray([]byte(p.Profile.JSON)); err != nil {
					return nil, err
				}
			}
			return described{p.Profile, p.Profile.Label()}, nil
		}),
		"import": typed(func(s *Server, _ context.Context, p struct {
			Text     string `json:"text"`
			Data     string `json:"data"` // Base64, for files
			Filename string `json:"filename"`
			Password string `json:"password"`
		}) (any, error) {
			b := []byte(p.Text)
			if p.Data != "" {
				var err error
				if b, err = base64.StdEncoding.DecodeString(p.Data); err != nil {
					return nil, err
				}
			}
			ps, err := profile.Import(b, p.Filename, p.Password)
			if err != nil {
				return nil, err
			}
			return describe(ps), nil
		}),
		"export": typed(func(s *Server, _ context.Context, p struct {
			Profiles []*profile.Profile    `json:"profiles"`
			Options  profile.ExportOptions `json:"options"`
		}) (any, error) {
			b, err := profile.Export(p.Profiles, p.Options)
			return string(b), err
		}),
		"native_config": typed(func(s *Server, _ context.Context, p struct {
			Profile *profile.Profile `json:"profile"`
		}) (any, error) {
			q := p.Profile
			if q == nil || q.Locked {
				return nil, errors.New("this config is locked")
			}
			switch q.Type {
			case profile.WireGuard:
				return map[string]string{"ext": ".conf", "text": q.WGConf()}, nil
			case profile.OpenVPN:
				return map[string]string{"ext": ".ovpn", "text": q.OpenVPN.Config}, nil
			case profile.XrayJSON:
				return map[string]string{"ext": ".json", "text": q.JSON}, nil
			}
			l, err := q.Link()
			return map[string]string{"ext": ".txt", "text": l}, err
		}),
		"xray_config": typed(func(s *Server, _ context.Context, p struct {
			Profile  *profile.Profile `json:"profile"`
			Settings json.RawMessage  `json:"settings"`
		}) (any, error) {
			if p.Profile == nil {
				return nil, errors.New("no profile")
			}
			if p.Profile.Locked {
				return nil, errors.New("this config is locked")
			}
			st, err := settings(p.Settings)
			if err != nil {
				return nil, err
			}
			return outbound.XrayConfig(p.Profile, engine.OutboundOptions(st, "", nil))
		}),
		"link": typed(func(s *Server, _ context.Context, p struct {
			Profile *profile.Profile `json:"profile"`
		}) (any, error) {
			if p.Profile == nil {
				return nil, errors.New("no profile")
			}
			return p.Profile.Link()
		}),
		"qr_encode": typed(func(s *Server, _ context.Context, p struct {
			Text string `json:"text"`
			Size int    `json:"size"`
		}) (any, error) {
			b, err := tools.QREncode(p.Text, p.Size)
			return tools.Base64(b), err
		}),
		"qr_decode": typed(func(s *Server, _ context.Context, p struct {
			Image string `json:"image"`
		}) (any, error) {
			b, err := base64.StdEncoding.DecodeString(p.Image)
			if err != nil {
				return nil, err
			}
			return tools.QRDecode(b)
		}),
		"payload": typed(func(s *Server, _ context.Context, p payload.Options) (any, error) { return payload.Generate(p), nil }),

		"ping":        typed(pingAll),
		"ping_cancel": typed(func(s *Server, _ context.Context, _ none) (any, error) { s.stopPings(nil); return true, nil }),
		"quick_ping": typed(func(s *Server, ctx context.Context, _ none) (any, error) {
			b, ok := s.eng.Active()
			if !ok {
				return nil, errors.New("not connected")
			}
			return tools.Delay(ctx, b.Dial, 10*time.Second)
		}),
		"http_ping": typed(func(s *Server, ctx context.Context, p struct {
			URL string `json:"url"`
		}) (any, error) {
			ms, status, err := tools.HTTPPing(ctx, s.dial(), p.URL, 10*time.Second)
			return map[string]any{"ms": ms, "status": status}, err
		}),
		"my_ip": typed(func(s *Server, ctx context.Context, _ none) (any, error) { return tools.MyIP(ctx, s.dial()) }),
		"map": typed(func(s *Server, ctx context.Context, p struct {
			Lat, Lon   float64
			Zoom, W, H int
		}) (any, error) {
			b, err := tools.Map(ctx, s.dial(), p.Lat, p.Lon, p.Zoom, p.W, p.H)
			return tools.Base64(b), err
		}),
		"host_to_ip": typed(func(s *Server, ctx context.Context, p struct {
			Host string `json:"host"`
			DNS  string `json:"dns"`
		}) (any, error) {
			if p.DNS == "" {
				p.DNS = "1.1.1.1"
			}
			v4, v6, names, err := tools.HostToIP(ctx, s.dial(), p.DNS, p.Host)
			return map[string][]string{"ipv4": v4, "ipv6": v6, "names": names}, err
		}),
		"host_check": typed(func(s *Server, ctx context.Context, p tools.CheckRequest) (any, error) {
			var lines []string
			err := tools.HostCheck(ctx, s.dial(), p, func(l string) { lines = append(lines, l) })
			if err != nil {
				lines = append(lines, "Error: "+err.Error())
			}
			return lines, nil
		}),
		"udp_check": typed(func(s *Server, ctx context.Context, _ none) (any, error) {
			listen, lookup := netx.ListenPacket, func(ctx context.Context, h string) (netip.Addr, error) {
				ips, err := netx.LookupIP(ctx, h)
				if err != nil {
					return netip.Addr{}, err
				}
				a, _ := netip.AddrFromSlice(ips[0])
				return a.Unmap(), nil
			}
			if b, ok := s.eng.Active(); ok {
				listen, lookup = b.ListenPacket, b.LookupIP
			}
			addr, ms, err := tools.UDPCheck(ctx, listen, lookup)
			return map[string]any{"address": addr, "ms": ms}, err
		}),

		"hotspot_status": typed(func(s *Server, _ context.Context, _ none) (any, error) { return hotspot.Get(), nil }),
		"hotspot_start": typed(func(s *Server, _ context.Context, p struct{ SSID, Password, Device, Band string }) (any, error) {
			if err := hotspot.Start(p.SSID, p.Password, p.Device, p.Band); err != nil {
				return nil, err
			}
			s.hot = true
			return hotspot.Get(), nil
		}),
		"hotspot_stop": typed(func(s *Server, _ context.Context, _ none) (any, error) {
			s.hot = false
			err := hotspot.Stop()
			return hotspot.Get(), err
		}),
		"local_addresses": typed(func(s *Server, _ context.Context, _ none) (any, error) {
			out := []string{}
			ifs, _ := net.Interfaces()
			for _, i := range ifs {
				if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || i.Name == vpn.Device || i.Name == vpn.OpenVPNDevice {
					continue
				}
				addrs, _ := i.Addrs()
				for _, a := range addrs {
					if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
						out = append(out, n.IP.String())
					}
				}
			}
			return out, nil
		}),
	}
}

func settings(raw json.RawMessage) (engine.Settings, error) {
	st := engine.Defaults()
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &st); err != nil {
			return st, fmt.Errorf("bad settings: %w", err)
		}
	}
	if st.ProxyPort < 1 || st.ProxyPort > 65535 {
		return st, errors.New("the local proxy port must be between 1 and 65535")
	}
	return st, nil
}

func (s *Server) stopPings(next context.CancelFunc) {
	s.pingsMu.Lock()
	defer s.pingsMu.Unlock()
	if s.pings != nil {
		s.pings()
	}
	s.pings = next
}

type pingParams struct {
	Profiles []*profile.Profile `json:"profiles"`
	Settings json.RawMessage    `json:"settings"`
}

// pingAll measures each profile over its own temporary connection and sends a
// "ping" event as each result arrives.
func pingAll(s *Server, ctx context.Context, p pingParams) (any, error) {
	st, err := settings(p.Settings)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.stopPings(cancel)
	opt := engine.OutboundOptions(st, s.runDir, nil)
	opt.Fragment = st.Fragment
	netx.SetFallbackDNS(st.DNS)
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, pr := range p.Profiles {
		if pr == nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-slots }()
			res := map[string]any{"profile_id": pr.ID}
			if ms, err := pingOne(ctx, pr, opt); err != nil {
				res["error"] = err.Error()
			} else {
				res["ms"] = ms
			}
			if ctx.Err() == nil {
				s.event("ping", res)
			}
		}()
	}
	wg.Wait()
	return true, nil
}

func pingOne(ctx context.Context, p *profile.Profile, opt outbound.Options) (_ int64, err error) {
	defer func() {
		if r := recover(); r != nil { // a broken profile must not end the connection in use
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	if p.Type == profile.OpenVPN {
		return 0, errors.New("ping is not available for OpenVPN")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := outbound.Connect(ctx, p, opt)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	return tools.Delay(ctx, out.Dial, 8*time.Second)
}
