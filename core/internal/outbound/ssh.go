package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"netmod/core/internal/dnstt"
	"netmod/core/internal/profile"
)

type sshOutbound struct {
	client *ssh.Client
	tunnel *dnstt.Client // set for SlowDNS
	done   chan struct{}
	once   sync.Once
	udpgw  *udpgwPool
}

var htmlTag = regexp.MustCompile(`<[^<>]*>`)

func connectSSH(ctx context.Context, p *profile.Profile, o Options) (Outbound, error) {
	opt := p.SSH
	s := &sshOutbound{done: make(chan struct{})}

	var base func(context.Context) (net.Conn, error)
	if opt.SlowDNS {
		d := p.DNSTT
		o.logf("Opening DNS tunnel to %s through %s (%s)", d.NameServer, d.Resolver, strings.ToUpper(dnstt.ResolverMode(d.Resolver)))
		t, err := dnstt.Connect(ctx, d.Resolver, d.NameServer, d.PublicKey, d.UTLS)
		if err != nil {
			return nil, err
		}
		o.logf("DNS tunnel is up")
		s.tunnel = t
		base = func(context.Context) (net.Conn, error) { return t.Dial() }
	}

	conn, err := dialChain(ctx, p.Server, p.Port, opt, o, base)
	if err != nil {
		s.Close()
		return nil, err
	}

	var newKey string
	var keyErr error
	cfg := &ssh.ClientConfig{
		User:          p.Username,
		ClientVersion: "SSH-2.0-OpenSSH_9.9",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			if opt.HostKey == "" {
				newKey = fp
				return nil
			}
			if fp != opt.HostKey {
				keyErr = fmt.Errorf("the server's host key has changed (now %s, was %s). If the server was reinstalled, clear the saved host key in the profile; otherwise someone may be intercepting the connection", fp, opt.HostKey)
				return keyErr
			}
			return nil
		},
		BannerCallback: func(msg string) error {
			for _, line := range strings.Split(htmlTag.ReplaceAllString(msg, ""), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					o.logf("Server message: %s", line)
				}
			}
			return nil
		},
	}
	setAlgorithms(cfg)
	if cfg.Auth, err = authMethods(p); err != nil {
		conn.Close()
		s.Close()
		return nil, err
	}

	stop := context.AfterFunc(ctx, func() { conn.Close() })
	o.logf("Authenticating as %s", p.Username)
	c, chans, reqs, err := ssh.NewClientConn(conn, p.Addr(), cfg)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		s.Close()
		switch {
		case keyErr != nil:
			return nil, keyErr
		case ctx.Err() != nil:
			return nil, errors.New("timed out waiting for the SSH server")
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, errors.New("login failed: wrong username, password or key, or the account has expired")
		}
		return nil, fmt.Errorf("SSH: %w", err)
	}
	o.logf("SSH connected, server %s", printable(string(c.ServerVersion())))
	if newKey != "" {
		o.logf("Server host key %s", newKey)
		if o.OnHostKey != nil {
			o.OnHostKey(newKey)
		}
	}
	s.client = ssh.NewClient(c, chans, reqs)

	gw := opt.UDPGW
	if gw == "" {
		gw = o.UDPGW
	}
	if gw != "" && gw != "off" {
		s.udpgw = newUDPGW(func(ctx context.Context) (net.Conn, error) { return s.Dial(ctx, gw) }, o.UDPGWBuffer)
	}

	go func() {
		s.client.Wait()
		s.Close()
	}()
	if s.tunnel != nil {
		go func() {
			select {
			case <-s.tunnel.Done():
				s.Close()
			case <-s.done:
			}
		}()
	}
	go s.keepalive(o)
	return s, nil
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
}

func setAlgorithms(cfg *ssh.ClientConfig) {
	// Preferred algorithms first; the old ones only match on servers (usually
	// Dropbear) that offer nothing better.
	good, old := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	cfg.KeyExchanges = append(good.KeyExchanges, old.KeyExchanges...)
	cfg.Ciphers = append(good.Ciphers, old.Ciphers...)
	cfg.MACs = append(good.MACs, old.MACs...)
	cfg.HostKeyAlgorithms = append(good.HostKeys, old.HostKeys...)
}

func authMethods(p *profile.Profile) ([]ssh.AuthMethod, error) {
	var out []ssh.AuthMethod
	if key := strings.TrimSpace(p.SSH.PrivateKey); key != "" {
		var (
			signer ssh.Signer
			err    error
		)
		if p.SSH.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(key+"\n"), []byte(p.SSH.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(key + "\n"))
		}
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		out = append(out, ssh.PublicKeys(signer))
	}
	if p.Password != "" || len(out) == 0 {
		out = append(out, ssh.Password(p.Password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range ans {
				ans[i] = p.Password
			}
			return ans, nil
		}))
	}
	return out, nil
}

func (s *sshOutbound) keepalive(o Options) {
	every := o.KeepAlive
	if every <= 0 {
		every = 20 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		reply := make(chan error, 1)
		go func() {
			_, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil)
			reply <- err
		}()
		select {
		case err := <-reply:
			if err != nil {
				s.Close()
				return
			}
		case <-time.After(max(every, 15*time.Second)):
			o.logf("The SSH server stopped responding")
			s.Close()
			return
		case <-s.done:
			return
		}
	}
}

func (s *sshOutbound) Dial(ctx context.Context, address string) (net.Conn, error) {
	return s.client.DialContext(ctx, "tcp", address)
}

func (s *sshOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	if s.udpgw == nil {
		return nil, ErrNoUDP
	}
	return s.udpgw.open(ctx)
}

func (s *sshOutbound) Done() <-chan struct{} { return s.done }

func (s *sshOutbound) Close() error {
	s.once.Do(func() {
		close(s.done)
		if s.udpgw != nil {
			s.udpgw.close()
		}
		if s.client != nil {
			s.client.Close()
		}
		if s.tunnel != nil {
			s.tunnel.Close()
		}
	})
	return nil
}
