//go:build !linux

package vpn

import "errors"

// VPN is not available on this platform.
type VPN struct{}

var errPlatform = errors.New("VPN mode needs Linux")

func Check() error               { return errPlatform }
func Start(Config) (*VPN, error) { return nil, errPlatform }
func (*VPN) Close()              {}
func Cleanup()                   {}
