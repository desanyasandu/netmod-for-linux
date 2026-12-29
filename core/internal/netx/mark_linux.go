package netx

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func setMark(c syscall.RawConn, mark int) error {
	var inner error
	err := c.Control(func(fd uintptr) {
		inner = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	})
	if err != nil {
		return err
	}
	return inner
}

// BindToDevice returns a dialer control function that ties a socket to iface.
func BindToDevice(iface string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var inner error
		err := c.Control(func(fd uintptr) { inner = unix.BindToDevice(int(fd), iface) })
		if err != nil {
			return err
		}
		return inner
	}
}
