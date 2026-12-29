package profile

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// fileMagic marks this app's own export format.
const fileMagic = "netmod-linux"

type exportFile struct {
	Format   string          `json:"format"`
	Version  int             `json:"version"`
	Profiles json.RawMessage `json:"profiles,omitempty"`
	Salt     []byte          `json:"salt,omitempty"`
	Data     []byte          `json:"data,omitempty"` // nonce + sealed profiles
}

// ErrPassword means the file needs a password, or a different one.
var ErrPassword = errors.New("password required")

// ExportOptions controls Export.
type ExportOptions struct {
	Password string `json:"password"`
	Lock     bool   `json:"lock"`    // hide the details from whoever imports it
	Note     string `json:"note"`    // shown when importing
	Expires  string `json:"expires"` // YYYY-MM-DD
}

// Export writes profiles in this app's own file format.
func Export(ps []*Profile, o ExportOptions) ([]byte, error) {
	if o.Lock && o.Password == "" {
		return nil, errors.New("a locked config needs a password")
	}
	if o.Expires != "" {
		if _, err := time.Parse(time.DateOnly, o.Expires); err != nil {
			return nil, errors.New("expiry date must look like 2027-01-31")
		}
	}
	out := make([]*Profile, 0, len(ps))
	for _, p := range ps {
		if p.Locked {
			return nil, fmt.Errorf("%q is locked and cannot be exported", p.Name)
		}
		c := *p
		c.ID = ""
		if o.Note != "" {
			c.Note = o.Note
		}
		if o.Expires != "" {
			c.Expires = o.Expires
		}
		c.Locked = o.Lock
		out = append(out, &c)
	}
	body, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	f := exportFile{Format: fileMagic, Version: 1}
	if o.Password == "" {
		f.Profiles = body
	} else {
		f.Salt = make([]byte, 16)
		rand.Read(f.Salt)
		aead, err := chacha20poly1305.NewX(deriveKey(o.Password, f.Salt))
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, aead.NonceSize())
		rand.Read(nonce)
		f.Data = aead.Seal(nonce, nonce, body, []byte(fileMagic))
	}
	return json.MarshalIndent(f, "", " ")
}

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, chacha20poly1305.KeySize)
}

// Import reads anything the user can paste, drop or open: share links (one per
// line, or a Base64 subscription), this app's files, WireGuard and OpenVPN
// configs and Xray JSON.
func Import(data []byte, filename, password string) ([]*Profile, error) {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(data) == 0 {
		return nil, errors.New("nothing to import")
	}
	text := string(data)
	name := strings.TrimSuffix(filename, extOf(filename))

	if data[0] == '{' {
		return importJSON(data, name, password)
	}
	if strings.Contains(text, "[Interface]") && strings.Contains(text, "[Peer]") {
		p, err := parseWGConf(text)
		if err != nil {
			return nil, err
		}
		if p.Name = name; name == "" {
			p.Name = p.Server
		}
		return []*Profile{p}, p.Validate()
	}
	if strings.EqualFold(extOf(filename), ".ovpn") || looksLikeOVPN(text) {
		p := &Profile{Type: OpenVPN, Name: name, OpenVPN: &OVPNOpt{Config: text}}
		p.Server, p.Port = ovpnRemote(text)
		if p.Name == "" {
			p.Name = p.Server
		}
		return []*Profile{p}, p.Validate()
	}
	if strings.Contains(text, "://") {
		return importLinks(text)
	}
	if dec, err := b64(text); err == nil && strings.Contains(string(dec), "://") {
		return importLinks(string(dec))
	}
	if strings.EqualFold(extOf(filename), ".nm") {
		return nil, ErrProprietary
	}
	return nil, errors.New("no supported config found")
}

func extOf(f string) string {
	if i := strings.LastIndexByte(f, '.'); i > 0 {
		return f[i:]
	}
	return ""
}

func importLinks(text string) ([]*Profile, error) {
	var (
		out   []*Profile
		first error
	)
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "://") {
			continue
		}
		p, err := ParseLink(line)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		out = append(out, p)
	}
	if len(out) > 0 {
		return out, nil
	}
	if first == nil {
		first = errors.New("no supported config link found")
	}
	return nil, first
}

func importJSON(data []byte, name, password string) ([]*Profile, error) {
	var f exportFile
	if err := json.Unmarshal(data, &f); err == nil && f.Format == fileMagic {
		if f.Version != 1 {
			return nil, errors.New("this file was made by a newer version of the app")
		}
		body := []byte(f.Profiles)
		if len(f.Data) > 0 {
			if password == "" {
				return nil, ErrPassword
			}
			aead, err := chacha20poly1305.NewX(deriveKey(password, f.Salt))
			if err != nil {
				return nil, err
			}
			if len(f.Data) < aead.NonceSize() {
				return nil, errors.New("damaged file")
			}
			n := aead.NonceSize()
			if body, err = aead.Open(nil, f.Data[:n], f.Data[n:], []byte(fileMagic)); err != nil {
				return nil, fmt.Errorf("%w: wrong password", ErrPassword)
			}
		}
		var ps []*Profile
		if err := json.Unmarshal(body, &ps); err != nil {
			return nil, errors.New("damaged file")
		}
		for _, p := range ps {
			if p == nil {
				return nil, errors.New("damaged file")
			}
			if err := p.Validate(); err != nil {
				return nil, fmt.Errorf("%s: %w", p.Name, err)
			}
			if p.Expired(time.Now()) {
				return nil, fmt.Errorf("%q expired on %s", p.Name, p.Expires)
			}
		}
		return ps, nil
	}
	var x struct {
		Outbounds []json.RawMessage `json:"outbounds"`
		Outbound  json.RawMessage   `json:"outbound"`
		Remarks   string            `json:"remarks"`
	}
	if err := json.Unmarshal(data, &x); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if len(x.Outbounds) == 0 && x.Outbound == nil {
		return nil, errors.New("the JSON has no outbounds")
	}
	if x.Remarks != "" {
		name = x.Remarks
	}
	if name == "" {
		name = "Xray JSON"
	}
	p := &Profile{Type: XrayJSON, Name: name, JSON: string(data)}
	p.Server, p.Port = xrayServer(data)
	return []*Profile{p}, nil
}

// Expired reports whether the config's last valid day has passed.
func (p *Profile) Expired(now time.Time) bool {
	if p.Expires == "" {
		return false
	}
	t, err := time.ParseInLocation(time.DateOnly, p.Expires, now.Location())
	return err != nil || !now.Before(t.AddDate(0, 0, 1))
}

// xrayServer finds the first server address in an Xray config, for display.
func xrayServer(data []byte) (string, int) {
	var c struct {
		Outbounds []struct {
			Settings struct {
				Address string `json:"address"`
				Port    int    `json:"port"`
				VNext   []struct {
					Address string `json:"address"`
					Port    int    `json:"port"`
				} `json:"vnext"`
				Servers []struct {
					Address string `json:"address"`
					Port    int    `json:"port"`
				} `json:"servers"`
			} `json:"settings"`
		} `json:"outbounds"`
	}
	_ = json.Unmarshal(data, &c) // best effort; address may legally be a list
	for _, o := range c.Outbounds {
		s := o.Settings
		switch {
		case len(s.VNext) > 0:
			return s.VNext[0].Address, s.VNext[0].Port
		case len(s.Servers) > 0:
			return s.Servers[0].Address, s.Servers[0].Port
		case s.Address != "":
			return s.Address, s.Port
		}
	}
	return "", 0
}

func parseWGConf(text string) (*Profile, error) {
	p := &Profile{Type: WireGuard, WG: &WGOpt{}}
	section, peers := "", 0
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			if section = strings.ToLower(line); section == "[peer]" {
				peers++
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || peers > 1 {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		add := func(dst *string) {
			if *dst != "" {
				*dst += ","
			}
			*dst += strings.ReplaceAll(v, " ", "")
		}
		switch k {
		case "privatekey":
			p.WG.PrivateKey = v
		case "address":
			add(&p.WG.Address)
		case "mtu":
			p.WG.MTU = atoi(v)
		case "reserved":
			p.WG.Reserved = strings.ReplaceAll(v, " ", "")
		case "publickey":
			p.WG.PublicKey = v
		case "presharedkey":
			p.WG.PresharedKey = v
		case "allowedips":
			add(&p.WG.AllowedIPs)
		case "persistentkeepalive":
			p.WG.KeepAlive = atoi(v)
		case "endpoint":
			host, port, err := net.SplitHostPort(v)
			if err != nil {
				return nil, errors.New("invalid WireGuard endpoint")
			}
			p.Server, p.Port = host, atoi(port)
		}
	}
	return p, nil
}

func looksLikeOVPN(text string) bool {
	client, remote := false, false
	for _, line := range strings.Split(text, "\n") {
		w := strings.Fields(line)
		if len(w) == 0 {
			continue
		}
		client = client || w[0] == "client" || w[0] == "tls-client"
		remote = remote || w[0] == "remote" && len(w) >= 2
	}
	return client && remote
}

func ovpnRemote(text string) (string, int) {
	port := 1194
	host := ""
	for _, line := range strings.Split(text, "\n") {
		w := strings.Fields(line)
		if len(w) >= 2 && w[0] == "port" {
			port = atoi(w[1])
		}
		if len(w) >= 2 && w[0] == "remote" && host == "" {
			host = w[1]
			if len(w) >= 3 {
				return host, atoi(w[2])
			}
		}
	}
	return host, port
}

// WGConf renders a WireGuard profile as a wg-quick file.
func (p *Profile) WGConf() string {
	var b strings.Builder
	w := p.WG
	line := func(k, v string) {
		if v != "" && v != "0" {
			fmt.Fprintf(&b, "%s = %s\n", k, v)
		}
	}
	b.WriteString("[Interface]\n")
	line("PrivateKey", w.PrivateKey)
	line("Address", w.Address)
	line("MTU", fmt.Sprint(w.MTU))
	b.WriteString("\n[Peer]\n")
	line("PublicKey", w.PublicKey)
	line("PresharedKey", w.PresharedKey)
	allowed := w.AllowedIPs
	if allowed == "" {
		allowed = "0.0.0.0/0, ::/0"
	}
	line("AllowedIPs", allowed)
	line("Endpoint", p.Addr())
	line("PersistentKeepalive", fmt.Sprint(w.KeepAlive))
	return b.String()
}

// SubscriptionText joins links the way subscription servers publish them.
func SubscriptionText(links []string) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n")))
}
