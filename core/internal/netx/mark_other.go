//go:build !linux

package netx

import "syscall"

func setMark(syscall.RawConn, int) error { return nil }

func BindToDevice(string) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error { return nil }
}
