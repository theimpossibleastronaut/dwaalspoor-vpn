package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	c.Services = []Service{{Name: `we"b`, Port: 80, Target: "127.0.0.1:8080", Allow: []string{}}}
	for k, v := range map[string]string{"tunnels.inbound_hops": "5", "network.seeds": "a:1#x, b:2#y", "participate.bandwidth_mbit": "2.5", "vpn.mode": "full", "exit.block_ports": "25,26"} {
		if err := c.Set(k, v); err != nil {
			t.Fatal(k, err)
		}
	}
	for k, v := range map[string]string{"tunnels.inbound_hops": "9", "control.listen": "0.0.0.0:80", "vpn.mode": "x", "nope.nope": "1"} {
		if c.Set(k, v) == nil {
			t.Fatal("accepted", k, v)
		}
	}
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	d, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, d) {
		t.Fatalf("differs:\n%+v\n%+v", c, d)
	}
	for _, k := range c.Keys() { // every setting must be in the template
		if _, n, _ := strings.Cut(k, "."); !strings.Contains(tpl.Tree.Root.String(), "\n"+n+" = ") {
			t.Error("setting missing from the template:", k)
		}
	}
}

// Whatever can be stored must be readable at the next start, and must not hide
// anything from who reads it. An agent can choose most of these texts.
func TestRefusesBadText(t *testing.T) {
	c, _ := Load(t.TempDir())
	for _, x := range [][2]string{{"participate.bandwidth_mbit", "NaN"}, {"participate.bandwidth_mbit", "+Inf"}, {"participate.bandwidth_mbit", "-1"},
		{"network.id", "a\ab"}, {"network.id", "a\vb"}, {"network.id", "a\x1b[2Kb"}, {"network.id", "a\nb"}, {"network.id", "a\u202eb"}, {"network.id", "a\xffb"}, {"exit.allow", "a\x1bb"},
		{"vpn.interface", ""}, {"vpn.interface", "../x"}, {"vpn.interface", "-x"}, {"vpn.interface", "a;reboot"}, {"vpn.interface", "a$(x)"}} {
		if c.Set(x[0], x[1]) == nil {
			t.Errorf("accepted %q", x)
		}
	}
	for _, x := range [][2]string{{"participate.bandwidth_mbit", "0"}, {"network.id", "réseau 1"}, {"vpn.interface", "tun7"}, {"vpn.interface", "Dwaalspoor VPN-2"}} {
		if err := c.Set(x[0], x[1]); err != nil {
			t.Error(err)
		}
	}
	for _, s := range []Service{{Name: "a\nb"}, {Name: "a", Allow: []string{"\x1b[1A"}}} {
		s.Port, s.Target = 80, "127.0.0.1:80"
		if s.Validate() == nil {
			t.Errorf("accepted %+v", s)
		}
	}
}

// A config of version 0.1 must keep its meaning: vpn.tun became vpn.adapter.
func TestOldTunSetting(t *testing.T) {
	for old, want := range map[string]string{"tun = false": "none", "tun = true": "auto", "": "auto"} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[vpn]\n"+old+"\n"), 0o600)
		c, err := Load(dir)
		if err != nil || c.VPN.Adapter != want {
			t.Errorf("%q: %v %v", old, c, err)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.toml"), []byte("[vpn]\nkil_switch = false\n"), 0o600)
	if _, err := Load(dir); err == nil {
		t.Error("a typo was accepted")
	}
}

// Full protection without an interface does not exist, so it must be refused.
func TestFullNeedsInterface(t *testing.T) {
	c, _ := Load(t.TempDir())
	for a, ok := range map[string]bool{"auto": true, "interface": true, "loopback": false, "none": false} {
		c.VPN.Adapter, c.VPN.Mode = a, "full"
		if err := c.Validate(); (err == nil) != ok {
			t.Error(a, err)
		}
	}
}

// Agents choose settings by their explanation, so every setting has one. What a
// locked or secret setting is must not depend on how someone spells it.
func TestHelpAndLocks(t *testing.T) {
	c := Default()
	for _, k := range c.Keys() {
		if len(Help(k)) < 15 {
			t.Errorf("%s has no explanation: %q", k, Help(k))
		}
		old := c.Text(k)
		if err := c.Set(k, old); err != nil || c.Text(k) != old {
			t.Errorf("%s: %q does not survive Text and Set: %v", k, old, err)
		}
	}
	for _, k := range []string{"mcp.scopes", "mcp.enabled", "control.listen", "storage.audit_days", "network.psk", "dev.allow_private_networks", "node.update_check"} {
		if !Locked(k) {
			t.Errorf("an agent can change %s", k)
		}
	}
	for _, k := range []string{"MCP.scopes", "mcp.Scopes", " mcp.scopes", "mcp.scopes "} {
		if err := c.Set(k, "status"); err == nil && !Locked(k) {
			t.Errorf("%q changes a locked setting", k)
		}
	}
	if Help("storage.keep_rows") != Help("storage.keep_days") || Help("participate.max_tunnels") == Help("participate.bandwidth_mbit") {
		t.Error("explanations are mixed up")
	}
}

func TestReach(t *testing.T) {
	for in, want := range map[string]string{
		"home.dwaalspoor 192.168.1.0/24":               "home.dwaalspoor 192.168.1.0/24 192.168.1.0/24",
		" home.dwaalspoor  192.168.1.77/24 ":           "home.dwaalspoor 192.168.1.0/24 192.168.1.0/24",
		"home.dwaalspoor 192.168.1.0/24 10.44.1.0/24":  "home.dwaalspoor 192.168.1.0/24 10.44.1.0/24",
		"home.dwaalspoor fd12:3456::/64":               "home.dwaalspoor fd12:3456::/64 fd12:3456::/64",
		"192.168.1.0/24":                               "",
		"home.dwaalspoor 8.8.8.0/24":                   "", // not private
		"home.dwaalspoor 0.0.0.0/0":                    "",
		"home.dwaalspoor ::/0":                         "",
		"home.dwaalspoor 127.0.0.0/8":                  "",
		"home.dwaalspoor fd5a::/16":                    "", // the overlay itself
		"home.dwaalspoor 192.168.1.0/24 10.44.0.0/16":  "", // another size
		"home.dwaalspoor 192.168.1.0/24 fd12::/24":     "",
		"home.dwaalspoor 192.168.1.0/24 10.1.1.0/24 x": "",
	} {
		r, err := ParseReach(in)
		got := ""
		if err == nil {
			got = r.Via + " " + r.Net.String() + " " + r.As.String()
		}
		if got != want {
			t.Errorf("%q: got %q, want %q (%v)", in, got, want, err)
		}
	}
}
