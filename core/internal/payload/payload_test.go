package payload

import (
	"strings"
	"testing"
)

func text(cs []Chunk) string {
	var b strings.Builder
	for _, c := range cs {
		b.WriteString(string(c.Data))
	}
	return b.String()
}

// Every combination of the generator must expand without leftover keywords.
func TestGenerateExpands(t *testing.T) {
	for _, m := range []string{"CONNECT", "GET", "POST"} {
		for _, inj := range []string{"normal", "front", "back"} {
			for _, sp := range []string{"", "split", "instant_split", "delay_split"} {
				for bits := 0; bits < 64; bits++ {
					b := func(n int) bool { return bits&(1<<n) != 0 }
					o := Options{URLHost: "a.example;b.example", Method: m, Injection: inj, Split: sp, OnlineHost: b(0), ForwardHost: b(0), ForwardFor: b(1), ReverseProxy: b(1), KeepAlive: b(2), UserAgent: b(2), WebSocket: b(3), DualConnect: b(4), Enhanced: b(5), Referer: b(5), Rotate: true, Extra: "X-A: 1\nX-B: 2"}
					tpl := Generate(o)
					cs := Expand(tpl, Vars{Host: "srv", Port: "22", UserAgent: "UA"})
					got := text(cs)
					if strings.ContainsAny(got, "[]") || !strings.HasSuffix(got, "\r\n") || !strings.Contains(got, "X-B: 2\r\n") {
						t.Fatalf("%+v\n%s\n%q", o, tpl, got)
					}
					if (sp != "") != (len(cs) > 1) {
						t.Fatalf("%q gave %d parts: %s", sp, len(cs), tpl)
					}
				}
			}
		}
	}
}
