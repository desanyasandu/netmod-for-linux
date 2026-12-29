// Package payload expands HTTP payload templates ("[method] [host_port] ...")
// into the bytes sent before the SSH handshake.
package payload

import (
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Vars holds the values that keywords expand to.
type Vars struct {
	Host, Port           string // SSH server
	ProxyHost, ProxyPort string // HTTP proxy, if any
	SNI, UserAgent       string
	ProxyUser, ProxyPass string
}

// DefaultUA is used for [ua] when no user agent is configured.
const DefaultUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"

// Chunk is one write of the expanded payload, sent Delay after the previous.
type Chunk struct {
	Data  []byte
	Delay time.Duration
}

// Keywords lists every supported keyword with a short explanation.
var Keywords = [][2]string{
	{"[method]", "Request method, CONNECT"},
	{"[host]", "SSH server host"},
	{"[port]", "SSH server port"},
	{"[host_port]", "SSH server as host:port"},
	{"[ssh]", "Same as [host_port]"},
	{"[protocol]", "HTTP/1.0"},
	{"[proxy_host]", "Proxy host"},
	{"[proxy_port]", "Proxy port"},
	{"[proxy]", "Proxy as host:port"},
	{"[sni]", "SNI host name"},
	{"[ua]", "User agent"},
	{"[auth]", "Proxy credentials in Base64"},
	{"[raw]", "Full CONNECT request with the closing blank line"},
	{"[real_raw]", "Same as [raw]"},
	{"[netdata]", "CONNECT request line without a line break"},
	{"[realdata]", "Same as [netdata]"},
	{"[crlf]", "Line break \\r\\n, repeat with [crlf*2]"},
	{"[cr]", "\\r, repeat with [cr*2]"},
	{"[lf]", "\\n, repeat with [lf*2]"},
	{"[lfcr]", "\\n\\r, repeat with [lfcr*2]"},
	{"[split]", "Send the rest as a separate packet after 100 ms, or [split=250]"},
	{"[instant_split]", "Send the rest as a separate packet at once"},
	{"[delay_split]", "Send the rest as a separate packet after 1 s"},
	{"[random=a;b;c]", "One of the values, picked at random"},
	{"[rotate=a;b;c]", "The next value on each connection"},
	{"[random_str=8]", "Random letters and digits of that length"},
}

var (
	keyword  = regexp.MustCompile(`\[([A-Za-z_]+)(?:([*=])([^\[\]]*))?\]`)
	rotateMu sync.Mutex
	rotateN  = map[string]int{}
)

const maxRepeat = 1000

// Expand turns template into the chunks to send.
func Expand(template string, v Vars) []Chunk {
	hostPort := v.Host + ":" + v.Port
	netData := "CONNECT " + hostPort + " HTTP/1.0"
	ua := v.UserAgent
	if ua == "" {
		ua = DefaultUA
	}
	simple := map[string]string{
		"method": "CONNECT", "protocol": "HTTP/1.0",
		"host": v.Host, "port": v.Port, "host_port": hostPort, "ssh": hostPort,
		"proxy_host": v.ProxyHost, "proxy_port": v.ProxyPort,
		"proxy": joinNonEmpty(v.ProxyHost, v.ProxyPort),
		"sni":   v.SNI, "ua": ua,
		"auth": base64.StdEncoding.EncodeToString([]byte(v.ProxyUser + ":" + v.ProxyPass)),
		"raw":  netData + "\r\n\r\n", "real_raw": netData + "\r\n\r\n",
		"netdata": netData, "realdata": netData,
		"crlf": "\r\n", "cr": "\r", "lf": "\n", "lfcr": "\n\r",
	}

	// Payloads are often shared with the escapes written out literally.
	template = strings.NewReplacer(`\r`, "\r", `\n`, "\n").Replace(template)

	var (
		out   []Chunk
		cur   strings.Builder
		delay time.Duration
		pos   int
	)
	// slot counts [rotate] uses, so that two in one payload move separately.
	slot := 0
	split := func(next time.Duration) {
		if cur.Len() > 0 {
			out = append(out, Chunk{[]byte(cur.String()), delay})
			cur.Reset()
		}
		delay = next
	}
	for _, m := range keyword.FindAllStringSubmatchIndex(template, -1) {
		cur.WriteString(template[pos:m[0]])
		pos = m[1]
		whole := template[m[0]:m[1]]
		name := strings.ToLower(template[m[2]:m[3]])
		op, arg := "", ""
		if m[4] >= 0 {
			op, arg = template[m[4]:m[5]], template[m[6]:m[7]]
		}
		if s, ok := simple[name]; ok && op != "=" {
			n := 1
			if op == "*" {
				var err error
				if n, err = strconv.Atoi(strings.TrimSpace(arg)); err != nil || n < 0 || n > maxRepeat {
					cur.WriteString(whole)
					continue
				}
			}
			cur.WriteString(strings.Repeat(s, n))
			continue
		}
		switch {
		case name == "split" && op == "":
			split(100 * time.Millisecond)
		case name == "split" && op == "=":
			ms, err := strconv.Atoi(strings.TrimSpace(arg))
			if err != nil || ms < 0 || ms > 30000 {
				ms = 100
			}
			split(time.Duration(ms) * time.Millisecond)
		case name == "instant_split":
			split(0)
		case name == "delay_split":
			split(time.Second)
		case name == "random" && op == "=":
			opts := strings.Split(arg, ";")
			cur.WriteString(opts[rand.IntN(len(opts))])
		case name == "rotate" && op == "=":
			opts := strings.Split(arg, ";")
			key := fmt.Sprint(slot, "|", arg)
			slot++
			rotateMu.Lock()
			cur.WriteString(opts[rotateN[key]%len(opts)])
			rotateN[key]++
			rotateMu.Unlock()
		case name == "random_str" && op == "=":
			n, err := strconv.Atoi(strings.TrimSpace(arg))
			if err != nil || n < 0 || n > maxRepeat {
				n = 8
			}
			cur.WriteString(randomString(n))
		default:
			cur.WriteString(whole) // not a keyword, e.g. an IPv6 literal
		}
	}
	cur.WriteString(template[pos:])
	split(0)
	return out
}

func joinNonEmpty(host, port string) string {
	if host == "" {
		return ""
	}
	return host + ":" + port
}

func randomString(n int) string {
	const set = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = set[rand.IntN(len(set))]
	}
	return string(b)
}

// Options drives Generate, the payload generator dialog.
type Options struct {
	URLHost   string `json:"url_host"`
	Method    string `json:"method"`    // CONNECT, GET, ...
	Injection string `json:"injection"` // normal, front, back
	Split     string `json:"split"`     // "", split, instant_split, delay_split
	Version   string `json:"version"`   // HTTP/1.1 or HTTP/1.0

	OnlineHost   bool   `json:"online_host"`
	ForwardHost  bool   `json:"forward_host"`
	ForwardFor   bool   `json:"forward_for"`
	ReverseProxy bool   `json:"reverse_proxy"`
	KeepAlive    bool   `json:"keep_alive"`
	UserAgent    bool   `json:"user_agent"`
	Referer      bool   `json:"referer"`
	WebSocket    bool   `json:"websocket"`
	DualConnect  bool   `json:"dual_connect"`
	Enhanced     bool   `json:"enhanced"` // full browser-like headers
	Rotate       bool   `json:"rotate"`
	Extra        string `json:"extra"`
}

// Generate builds a payload template from the dialog's options.
func Generate(o Options) string {
	method := strings.ToUpper(strings.TrimSpace(o.Method))
	if method == "" {
		method = "CONNECT"
	}
	version := o.Version
	if version == "" {
		version = "HTTP/1.1"
	}
	host := strings.TrimSpace(o.URLHost)
	host = strings.TrimPrefix(strings.TrimPrefix(host, "http://"), "https://")
	if host == "" {
		host = "[host]"
	} else if o.Rotate && strings.Contains(host, ";") {
		host = "[rotate=" + host + "]"
	}

	var headers strings.Builder
	h := func(k, v string) { headers.WriteString(k + ": " + v + "[crlf]") }
	h("Host", host)
	if o.OnlineHost {
		h("X-Online-Host", host)
	}
	if o.ForwardHost {
		h("X-Forward-Host", host)
	}
	if o.ForwardFor {
		h("X-Forwarded-For", host)
	}
	if o.ReverseProxy {
		h("X-Host", host)
	}
	if o.WebSocket {
		h("Upgrade", "websocket")
		h("Connection", "Upgrade")
	} else if o.KeepAlive {
		h("Connection", "Keep-Alive")
		h("Proxy-Connection", "Keep-Alive")
	}
	if o.UserAgent || o.Enhanced {
		h("User-Agent", "[ua]")
	}
	if o.Referer {
		h("Referer", "http://"+host+"/")
	}
	if o.Enhanced {
		h("Accept", "*/*")
		h("Accept-Language", "en-US,en;q=0.9")
		h("Cache-Control", "no-cache")
		if o.WebSocket {
			h("Sec-WebSocket-Version", "13")
			h("Sec-WebSocket-Key", "[random_str=22]==")
		}
	}
	if x := strings.TrimSpace(o.Extra); x != "" {
		headers.WriteString(strings.ReplaceAll(strings.ReplaceAll(x, "\r\n", "\n"), "\n", "[crlf]") + "[crlf]")
	}

	var own string
	switch {
	case o.WebSocket:
		m := method
		if m == "CONNECT" {
			m = "GET"
		}
		own = m + " / " + version + "[crlf]" + headers.String() + "[crlf]"
	case method == "CONNECT":
		own = "CONNECT [host_port] " + version + "[crlf]" + headers.String() + "[crlf]"
	default:
		own = method + " http://" + host + "/ " + version + "[crlf]" + headers.String() + "[crlf]"
	}

	sep := ""
	if o.Split != "" {
		sep = "[" + o.Split + "]"
	}
	plain := "CONNECT [host_port] " + version + "[crlf][crlf]"
	switch o.Injection {
	case "front":
		own = own + sep + plain
	case "back":
		own = plain + sep + own
	default:
		if sep != "" {
			// Without a second request there is only the header end to split at.
			own = strings.TrimSuffix(own, "[crlf]") + sep + "[crlf]"
		}
	}
	if o.DualConnect {
		own += plain
	}
	return own
}
