// Package hotspot shares the connection over Wi-Fi with NetworkManager.
package hotspot

import (
	"errors"
	"os"
	"strings"
	"unicode/utf8"

	"netmod/core/internal/sys"
)

const (
	conName = "NetMod Hotspot"
	apIface = "netmodap0"
)

// Device is a Wi-Fi adapter.
type Device struct {
	Name  string `json:"name"`
	State string `json:"state"`
	InUse bool   `json:"in_use"` // connected to a network
}

// Status of the hotspot.
type Status struct {
	Available bool     `json:"available"`
	Problem   string   `json:"problem,omitempty"`
	Active    bool     `json:"active"`
	Device    string   `json:"device,omitempty"`
	Devices   []Device `json:"devices"`
}

// Get reports the adapters and whether the hotspot runs.
func Get() Status {
	s := Status{Devices: []Device{}}
	out, err := sys.Run("", "nmcli", "-t", "-e", "no", "-f", "TYPE,DEVICE,STATE,CONNECTION", "device")
	if err != nil {
		s.Problem = "The hotspot needs NetworkManager"
		return s
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.SplitN(l, ":", 4)
		if len(f) < 4 || f[0] != "wifi" {
			continue
		}
		if f[3] == conName {
			s.Active, s.Device = strings.HasPrefix(f[2], "connected"), f[1]
			if f[1] == apIface {
				continue
			}
		}
		s.Devices = append(s.Devices, Device{f[1], f[2], strings.HasPrefix(f[2], "connected") && f[3] != conName})
	}
	if s.Available = len(s.Devices) > 0; !s.Available {
		s.Problem = "No Wi-Fi adapter found"
	}
	return s
}

// Start creates the hotspot.
func Start(ssid, password, device, band string) error {
	if n := len(ssid); n < 1 || n > 32 || !utf8.ValidString(ssid) {
		return errors.New("the SSID must have 1 to 32 characters")
	}
	if n := len(password); n < 8 || n > 63 {
		return errors.New("the password must have 8 to 63 characters")
	}
	s := Get()
	if !s.Available {
		return errors.New(s.Problem)
	}
	var dev *Device
	for i := range s.Devices {
		if d := &s.Devices[i]; d.Name == device || device == "" && (dev == nil || dev.InUse && !d.InUse) {
			dev = d
		}
	}
	if dev == nil {
		return errors.New("the Wi-Fi adapter " + device + " is gone")
	}
	Stop()
	iface, channel := dev.Name, ""
	if dev.InUse {
		// Keep the current Wi-Fi connection: run the access point on a second
		// virtual interface of the same radio, which has to share its channel.
		if _, err := sys.Run("", "iw", "dev", dev.Name, "interface", "add", apIface, "type", "__ap"); err != nil {
			return errors.New(dev.Name + " is connected to a Wi-Fi network and cannot run a hotspot at the same time; use Ethernet, a second adapter, or disconnect it first (" + err.Error() + ")")
		}
		iface = apIface
		channel, band = currentChannel(dev.Name)
	}
	args := []string{"connection", "add", "type", "wifi", "ifname", iface, "con-name", conName, "autoconnect", "no", "ssid", ssid,
		"802-11-wireless.mode", "ap", "ipv4.method", "shared", "ipv6.method", "disabled",
		"802-11-wireless-security.key-mgmt", "wpa-psk", "802-11-wireless-security.proto", "rsn",
		"802-11-wireless-security.pairwise", "ccmp", "802-11-wireless-security.psk", password}
	if band == "a" || band == "bg" {
		args = append(args, "802-11-wireless.band", band)
	}
	if channel != "" {
		args = append(args, "802-11-wireless.channel", channel)
	}
	if _, err := sys.Run("", "nmcli", args...); err != nil {
		removeIface()
		return err
	}
	if _, err := sys.Run("", "nmcli", "--wait", "25", "connection", "up", conName); err != nil {
		Stop()
		return errors.New("the hotspot did not start: " + err.Error())
	}
	return nil
}

func currentChannel(dev string) (channel, band string) {
	out, _ := sys.Run("", "nmcli", "-t", "-e", "no", "-f", "ACTIVE,CHAN,DEVICE", "device", "wifi", "list", "ifname", dev, "--rescan", "no")
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Split(l, ":"); len(f) == 3 && f[0] == "yes" {
			if len(f[1]) > 2 || len(f[1]) == 2 && f[1] > "14" {
				return f[1], "a"
			}
			return f[1], "bg"
		}
	}
	return "", ""
}

// Stop removes the hotspot.
func Stop() error {
	_, err := sys.Run("", "nmcli", "connection", "delete", conName)
	removeIface()
	if err != nil && strings.Contains(err.Error(), conName) { // it did not exist
		return nil
	}
	return err
}

func removeIface() {
	if _, err := os.Stat("/sys/class/net/" + apIface); err == nil {
		sys.Run("", "iw", "dev", apIface, "del")
	}
}
