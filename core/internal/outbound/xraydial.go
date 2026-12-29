package outbound

import (
	"strconv"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	xout "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

// Xray keeps the outbound manager behind "dialerProxy" and the DNS client of
// its dialer in process globals: every new instance takes them away from the
// ones already running, so testing the ping of other profiles would break the
// connection in use. xrayInstances stands in for them and sends each request to
// the instance it came from, told apart by a prefix on the tag.
type xrayInstances struct {
	xout.Manager // nil; the dialer only calls GetHandler

	sync.Mutex
	last int
	live []*liveXray
}

type liveXray struct {
	id   string
	inst *core.Instance
}

var instances xrayInstances

const tagSep = "\x1f"

func (l *liveXray) handler(tag string) xout.Handler {
	if m, _ := l.inst.GetFeature(xout.ManagerType()).(xout.Manager); m != nil {
		return m.GetHandler(tag)
	}
	return nil
}

func (x *xrayInstances) GetHandler(tag string) xout.Handler {
	id, name, ok := strings.Cut(tag, tagSep)
	if !ok {
		name = tag
	}
	x.Lock()
	defer x.Unlock()
	for _, l := range x.live {
		if ok && l.id != id {
			continue
		}
		if h := l.handler(name); h != nil {
			return h
		}
	}
	return nil
}

func (x *xrayInstances) newID() string {
	x.Lock()
	defer x.Unlock()
	x.last++
	return strconv.Itoa(x.last)
}

// create makes an instance and takes the globals back at once.
func (x *xrayInstances) create(c *core.Config, id string) (*core.Instance, error) {
	x.Lock()
	defer x.Unlock()
	inst, err := core.New(c)
	if err == nil {
		x.live = append(x.live, &liveXray{id, inst})
	}
	x.install()
	return inst, err
}

func (x *xrayInstances) remove(inst *core.Instance) {
	x.Lock()
	defer x.Unlock()
	for i, l := range x.live {
		if l.inst == inst {
			x.live = append(x.live[:i:i], x.live[i+1:]...)
			break
		}
	}
	x.install()
}

func (x *xrayInstances) install() {
	var dc dns.Client
	if len(x.live) > 0 {
		dc, _ = x.live[0].inst.GetFeature(dns.ClientType()).(dns.Client)
	}
	internet.InitSystemDialer(dc, x)
}

// tagDialerProxies puts the instance's id in front of every dialerProxy tag.
func tagDialerProxies(c *core.Config, id string) error {
	for _, ob := range c.Outbound {
		if ob.SenderSettings == nil {
			continue
		}
		msg, err := ob.SenderSettings.GetInstance()
		if err != nil {
			return err
		}
		sc, ok := msg.(*proxyman.SenderConfig)
		if !ok || sc.StreamSettings == nil || sc.StreamSettings.SocketSettings == nil || sc.StreamSettings.SocketSettings.DialerProxy == "" {
			continue
		}
		sc.StreamSettings.SocketSettings.DialerProxy = id + tagSep + sc.StreamSettings.SocketSettings.DialerProxy
		ob.SenderSettings = serial.ToTypedMessage(sc)
	}
	return nil
}
