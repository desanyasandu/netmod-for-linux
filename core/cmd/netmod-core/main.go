// Command netmod-core is the network engine of NetMod for Linux.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"netmod/core/internal/engine"
	"netmod/core/internal/profile"
	"netmod/core/internal/rpc"
	"netmod/core/internal/vpn"
)

const usage = `netmod-core ` + "%s" + `

Usage:
  netmod-core serve                     talk to the user interface on stdin/stdout
  netmod-core connect [--proxy] CONFIG  connect without a user interface;
                                        CONFIG is a share link or a file
  netmod-core check                     report whether VPN mode can work
  netmod-core cleanup                   undo network changes left by a crash
  netmod-core version
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if os.Getenv("XRAY_LOCATION_ASSET") == "" {
		exe, _ := os.Executable()
		for _, d := range []string{"/usr/share/netmod", filepath.Join(filepath.Dir(exe), "../share/netmod"), filepath.Dir(exe)} {
			if _, err := os.Stat(filepath.Join(d, "geoip.dat")); err == nil {
				os.Setenv("XRAY_LOCATION_ASSET", d)
				break
			}
		}
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		dir, err := os.MkdirTemp(os.Getenv("XDG_RUNTIME_DIR"), "netmod-")
		if err != nil {
			dir, err = os.MkdirTemp("", "netmod-")
		}
		if err != nil {
			fatal(err)
		}
		rpc.Serve(ctx, os.Stdin, os.Stdout, dir)
		os.RemoveAll(dir)
	case "connect":
		if err := connect(ctx, os.Args[2:]); err != nil {
			fatal(err)
		}
	case "check":
		if err := vpn.Check(); err != nil {
			fatal(err)
		}
		fmt.Println("VPN mode is available")
	case "cleanup":
		vpn.Cleanup()
	case "version":
		fmt.Println(rpc.Version)
	default:
		fmt.Fprintf(os.Stderr, usage, rpc.Version)
		os.Exit(2)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "netmod-core:", err)
	os.Exit(1)
}

func connect(ctx context.Context, args []string) error {
	st := engine.Defaults()
	if s := os.Getenv("NETMOD_SETTINGS"); s != "" {
		if err := json.Unmarshal([]byte(s), &st); err != nil {
			return fmt.Errorf("NETMOD_SETTINGS: %w", err)
		}
	}
	if len(args) > 0 && args[0] == "--proxy" {
		st.Mode, args = "proxy", args[1:]
	}
	if len(args) != 1 {
		return fmt.Errorf("connect needs one link or file")
	}
	data, name := []byte(args[0]), ""
	if b, err := os.ReadFile(args[0]); err == nil {
		data, name = b, filepath.Base(args[0])
	}
	ps, err := profile.Import(data, name, os.Getenv("NETMOD_PASSWORD"))
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "netmod-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	stopped := make(chan string, 1)
	e := engine.New(dir, engine.Events{
		Log: func(m string) { fmt.Fprintln(os.Stderr, m) },
		State: func(s engine.Status) {
			if s.State == engine.Stopped {
				select {
				case stopped <- s.Error:
				default:
				}
			}
		},
	})
	if err := e.Start(ps[0], st); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		e.Stop()
		return nil
	case msg := <-stopped:
		if msg != "" {
			return fmt.Errorf("connection ended: %s", msg)
		}
		return nil
	}
}
