package outbound

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"netmod/core/internal/netx"
	"netmod/core/internal/profile"
	"netmod/core/internal/sys"
)

// ovpnOutbound runs the system's openvpn and sends traffic into its device.
type ovpnOutbound struct {
	cmd      *exec.Cmd
	dev      string
	dns      []string
	done     chan struct{}
	exited   chan struct{}
	once     sync.Once
	dir      string
	proxy    net.Listener
	resolver *net.Resolver
}

// ovpnBlocked lists directives that must not come from an imported file:
// they run programs, write files, or fight with this app over routing.
var ovpnBlocked = map[string]bool{
	"up": true, "down": true, "up-restart": true, "down-pre": true, "route-up": true, "route-pre-down": true, "ipchange": true,
	"script-security": true, "plugin": true, "tls-verify": true, "auth-user-pass-verify": true, "client-connect": true, "client-disconnect": true,
	"learn-address": true, "tls-crypt-v2-verify": true, "tls-export-cert": true, "iproute": true, "management": true, "management-client": true,
	"management-hold": true, "management-query-passwords": true, "daemon": true, "log": true, "log-append": true, "syslog": true, "status": true,
	"writepid": true, "user": true, "group": true, "chroot": true, "cd": true, "dev": true, "dev-type": true, "dev-node": true, "config": true,
	"redirect-gateway": true, "redirect-private": true, "route": true, "route-ipv6": true, "route-noexec": true, "route-nopull": true,
	"block-outside-dns": true, "register-dns": true, "auth-user-pass": true, "auth-nocache": true, "mark": true, "setenv": true, "setenv-safe": true,
	"engine": true, "providers": true, "pkcs11-providers": true, "capath": true, "mktun": true, "rmtun": true, "replay-persist": true, "http-proxy": true,
	"socks-proxy": true, "verb": true, "mute": true, "tmp-dir": true, "dns-updown": true, "service": true,
}

// sanitizeOVPN drops blocked directives and leaves inline blocks alone.
func sanitizeOVPN(cfg string) (clean string, dropped []string) {
	var b strings.Builder
	block := ""
	for _, line := range strings.Split(strings.ReplaceAll(cfg, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if block != "" {
			if t == "</"+block+">" {
				block = ""
			}
			b.WriteString(line + "\n")
			continue
		}
		if strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") && !strings.HasPrefix(t, "</") {
			block = t[1 : len(t)-1]
			if block == "connection" {
				block = "" // holds ordinary directives
			}
			b.WriteString(line + "\n")
			continue
		}
		if w := strings.Fields(t); len(w) > 0 {
			// OpenVPN also accepts quoted and "--"-prefixed option names.
			name := strings.ToLower(strings.TrimPrefix(strings.Trim(w[0], `"'`), "--"))
			if strings.ContainsAny(name, `\"'`) || ovpnBlocked[name] {
				dropped = append(dropped, name)
				continue
			}
		}
		b.WriteString(line + "\n")
	}
	return b.String(), dropped
}

func connectOpenVPN(ctx context.Context, p *profile.Profile, o Options) (_ Outbound, err error) {
	bin, err := sys.Find("openvpn")
	if err != nil {
		return nil, errors.New("OpenVPN is not installed; install the openvpn package")
	}
	dir, err := os.MkdirTemp(o.RunDir, "ovpn-")
	if err != nil {
		return nil, err
	}
	v := &ovpnOutbound{dev: o.OpenVPNDevice, dns: o.DNS, done: make(chan struct{}), exited: make(chan struct{}), dir: dir}
	defer func() {
		if err != nil {
			v.Close()
		}
	}()

	cfg, dropped := sanitizeOVPN(p.OpenVPN.Config)
	for _, d := range dropped {
		switch d {
		case "up", "down", "plugin", "route-up", "tls-verify", "iproute", "ipchange":
			o.logf("Ignored %q in the OpenVPN config: it would run a program", d)
		}
	}
	file := filepath.Join(dir, "client.ovpn")
	if err = os.WriteFile(file, []byte(cfg), 0o600); err != nil {
		return nil, err
	}
	args := []string{"--config", file, "--dev", v.dev, "--dev-type", "tun", "--route-noexec", "--script-security", "1", "--auth-nocache",
		"--mark", strconv.Itoa(netx.Mark), "--connect-retry-max", "2", "--verb", "3", "--suppress-timestamps",
		"--pull-filter", "ignore", "redirect-gateway", "--pull-filter", "ignore", "block-outside-dns", "--pull-filter", "ignore", "dhcp-option", "--pull-filter", "ignore", "dns "}
	if p.Username != "" {
		cred := filepath.Join(dir, "auth")
		if err = os.WriteFile(cred, []byte(p.Username+"\n"+p.Password+"\n"), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--auth-user-pass", cred, "--auth-retry", "none")
	} else if hasDirective(p.OpenVPN.Config, "auth-user-pass") {
		return nil, errors.New("this OpenVPN server needs a username and password")
	}
	if p.OpenVPN.UseTunnel && p.SSH != nil {
		if err = v.startProxy(p.SSH, o); err != nil {
			return nil, err
		}
		args = append(args, "--http-proxy", "127.0.0.1", strconv.Itoa(v.proxy.Addr().(*net.TCPAddr).Port))
	}

	v.cmd = sys.Command(bin, args...)
	v.cmd.Dir = dir
	out, err := v.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	v.cmd.Stderr = v.cmd.Stdout
	o.logf("Starting OpenVPN")
	wait, err := sys.Start(v.cmd)
	if err != nil {
		v.cmd = nil
		return nil, fmt.Errorf("openvpn: %w", err)
	}
	ready := make(chan struct{})
	var mu sync.Mutex
	last, tail := "", ""
	go func() {
		sc := bufio.NewScanner(out)
		up := false
		for sc.Scan() {
			line := sc.Text()
			if line != "" && !strings.Contains(line, "process exiting") {
				mu.Lock()
				tail = line
				mu.Unlock()
			}
			switch {
			case strings.Contains(line, "Initialization Sequence Completed"):
				if !up {
					up = true
					close(ready)
				}
			case strings.Contains(line, "AUTH_FAILED"):
				mu.Lock()
				last = "OpenVPN login failed: wrong username or password"
				mu.Unlock()
			case strings.Contains(line, "Options error:"), strings.Contains(line, "ERROR"), strings.Contains(line, "Cannot"):
				mu.Lock()
				last = "OpenVPN: " + line
				mu.Unlock()
				o.logf("OpenVPN: %s", line)
			case strings.Contains(line, "Peer Connection Initiated"), strings.HasPrefix(line, "VERIFY"), strings.Contains(line, "Attempting to establish"):
				o.logf("OpenVPN: %s", line)
			}
		}
		wait()
		close(v.exited)
		v.Close()
	}()
	select {
	case <-ready:
	case <-v.exited:
		mu.Lock()
		defer mu.Unlock()
		if last == "" {
			last = "OpenVPN stopped: " + tail
		}
		return nil, errors.New(last)
	case <-ctx.Done():
		return nil, errors.New("timed out waiting for OpenVPN")
	}
	// Replies arrive on a device that is not the default route.
	sys.WriteSysctl("net/ipv4/conf/"+v.dev+"/rp_filter", "2")
	v.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		server := "1.1.1.1:53"
		if len(v.dns) > 0 {
			server = v.dns[0]
		}
		return v.dialer().DialContext(ctx, "tcp", server)
	}}
	o.logf("OpenVPN connected")
	return v, nil
}

func hasDirective(cfg, name string) bool {
	for _, l := range strings.Split(cfg, "\n") {
		if w := strings.Fields(l); len(w) > 0 && w[0] == name {
			return true
		}
	}
	return false
}

// startProxy offers openvpn an HTTP proxy that applies the profile's own
// proxy, TLS and payload settings.
func (v *ovpnOutbound) startProxy(opt *profile.SSHOpt, o Options) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	v.proxy = ln
	chain := *opt
	if chain.ResponsePosition == 0 {
		chain.ResponsePosition = 1 // there is no SSH banner to look for
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				host, port, err := net.SplitHostPort(req.Host)
				if err != nil {
					return
				}
				pn, _ := strconv.Atoi(port)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				up, err := dialChain(ctx, host, pn, &chain, o, nil)
				if err != nil {
					o.logf("%v", err)
					io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
				go func() { io.Copy(up, br); up.Close() }()
				io.Copy(c, up)
			}()
		}
	}()
	return nil
}

func (v *ovpnOutbound) dialer() *net.Dialer {
	d := netx.Dialer(15 * time.Second)
	bind := netx.BindToDevice(v.dev)
	d.Control = func(n, a string, c syscall.RawConn) error {
		return errors.Join(netx.Control(n, a, c), bind(n, a, c))
	}
	d.Resolver = v.resolver
	return d
}

func (v *ovpnOutbound) Dial(ctx context.Context, address string) (net.Conn, error) {
	return v.dialer().DialContext(ctx, "tcp4", address)
}

func (v *ovpnOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: v.dialer().Control}
	return lc.ListenPacket(ctx, "udp4", "")
}

func (v *ovpnOutbound) Done() <-chan struct{} { return v.done }

func (v *ovpnOutbound) Close() error {
	v.once.Do(func() {
		close(v.done)
		if v.proxy != nil {
			v.proxy.Close()
		}
		if v.cmd != nil {
			v.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-v.exited:
			case <-time.After(3 * time.Second):
				v.cmd.Process.Kill()
			}
		}
		os.RemoveAll(v.dir)
	})
	return nil
}
