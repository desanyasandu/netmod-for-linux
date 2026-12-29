//go:build !linux

package sys

import "os/exec"

func Command(bin string, args ...string) *exec.Cmd { return exec.Command(bin, args...) }

func Start(cmd *exec.Cmd) (wait func(), err error) {
	return func() { cmd.Wait() }, cmd.Start()
}

func HasNetAdmin() bool { return false }
