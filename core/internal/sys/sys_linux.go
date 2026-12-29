package sys

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Command prepares a child process. File capabilities are not inherited, so
// they are passed on explicitly. The environment is not: LD_PRELOAD and the
// like would run code with these rights.
func Command(bin string, args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{}
	if os.Geteuid() != 0 && HasNetAdmin() {
		cmd.SysProcAttr.AmbientCaps = []uintptr{unix.CAP_NET_ADMIN}
	}
	return cmd
}

// Start runs cmd so that it ends with this process even if that one is killed.
// The kernel ties the child to the thread that started it, so that thread waits
// for it. Read all output before calling wait.
func Start(cmd *exec.Cmd) (wait func(), err error) {
	started, read := make(chan error), make(chan struct{})
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)
		cmd.SysProcAttr.Pdeathsig = syscall.SIGTERM
		err := cmd.Start()
		started <- err
		if err == nil {
			<-read
			cmd.Wait()
		}
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	return func() { close(read); <-done }, nil
}

// HasNetAdmin reports whether this process may change the network setup.
func HasNetAdmin() bool {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			return n&(1<<unix.CAP_NET_ADMIN) != 0
		}
	}
	return false
}
