package outbound

import (
	"context"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
	core "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Xray's Trojan client collects its header and whatever the application has
// already sent in one 8 KB buffer, and drops the connection if that does not
// fit ("buffer is full"). An upload that starts before the server answered is
// enough. trojanClient hands it a first portion which always fits.
type trojanClient struct{ *trojan.Client }

const (
	trojanFirst  = 4096
	trojanHeader = 56 + 2 + 1 + 1 + 1 + 255 + 2 + 2
)

func (t trojanClient) Process(ctx context.Context, link *transport.Link, d internet.Dialer) error {
	if r, ok := link.Reader.(buf.TimeoutReader); ok {
		link = &transport.Link{Reader: &firstReader{Reader: link.Reader, timeout: r}, Writer: link.Writer}
	}
	return t.Client.Process(ctx, link, d)
}

type firstReader struct {
	buf.Reader
	timeout buf.TimeoutReader
	rest    buf.MultiBuffer
}

func (r *firstReader) ReadMultiBufferTimeout(d time.Duration) (buf.MultiBuffer, error) {
	if !r.rest.IsEmpty() {
		return r.ReadMultiBuffer()
	}
	mb, err := r.timeout.ReadMultiBufferTimeout(d)
	if err != nil || mb.IsEmpty() {
		return mb, err
	}
	if mb[0].UDP == nil && mb[0].Len() > trojanFirst {
		r.rest, mb = buf.SplitSize(mb, trojanFirst)
		return mb, nil
	}
	// Every UDP packet gets a header of its own, so count one per buffer.
	size, n := mb[0].Len()+trojanHeader, 1
	for n < len(mb) && size+mb[n].Len()+trojanHeader <= trojanFirst+trojanHeader {
		size += mb[n].Len() + trojanHeader
		n++
	}
	r.rest = append(r.rest, mb[n:]...)
	return mb[:n:n], nil
}

func (r *firstReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if !r.rest.IsEmpty() {
		mb := r.rest
		r.rest = nil
		return mb, nil
	}
	return r.Reader.ReadMultiBuffer()
}

func (r *firstReader) Interrupt() {
	r.rest = buf.ReleaseMulti(r.rest)
	common.Interrupt(r.Reader)
}

// The wrapper needs a configuration type Xray does not use itself.
func init() {
	common.Must(common.RegisterConfig((*wrapperspb.BytesValue)(nil), func(ctx context.Context, c any) (any, error) {
		cfg := &trojan.ClientConfig{}
		if err := proto.Unmarshal(c.(*wrapperspb.BytesValue).Value, cfg); err != nil {
			return nil, err
		}
		cl, err := trojan.NewClient(ctx, cfg)
		if err != nil {
			return nil, err
		}
		return trojanClient{cl}, nil
	}))
}

func wrapTrojan(c *core.Config) error {
	for _, ob := range c.Outbound {
		msg, err := ob.ProxySettings.GetInstance()
		if err != nil {
			return err
		}
		if cfg, ok := msg.(*trojan.ClientConfig); ok {
			b, err := proto.Marshal(cfg)
			if err != nil {
				return err
			}
			ob.ProxySettings = serial.ToTypedMessage(wrapperspb.Bytes(b))
		}
	}
	return nil
}
