//go:build linux

package osnet

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"dwaalspoor-vpn/internal/vnet"
)

// Runs in its own mount namespace, so the real /etc/resolv.conf stays untouched.
func TestResolvConfLink(t *testing.T) {
	if os.Getenv("IN_NS") == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		d := t.TempDir()
		c := exec.Command("unshare", "-m", "sh", "-c", "cp -a /etc/. "+d+"/ 2>/dev/null; mount --bind "+d+" /etc && rm -f /etc/resolv.conf && echo 'nameserver 9.9.9.9' > /etc/shared && ln -s shared /etc/resolv.conf && exec "+os.Args[0]+" -test.run TestResolvConfLink -test.v")
		c.Env = append(os.Environ(), "IN_NS=1")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	up, err := takeResolvConf(vnet.DNS4)
	if err != nil || len(up) != 1 || up[0].String() != "9.9.9.9:53" {
		t.Fatal(up, err)
	}
	if b, _ := os.ReadFile("/etc/shared"); !strings.HasPrefix(string(b), "nameserver 9.9.9.9") {
		t.Fatal("wrote through the link")
	}
	restoreResolvConf()
	if l, err := os.Readlink("/etc/resolv.conf"); err != nil || l != "shared" {
		t.Fatal("link not restored", l, err)
	}
}
