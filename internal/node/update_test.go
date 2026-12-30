package node

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"testing"

	"dwaalspoor-vpn/internal/config"
)

func TestNewer(t *testing.T) {
	for _, x := range []struct {
		a, b string
		want bool
	}{{"0.5.0", "0.4.2", true}, {"0.10.0", "0.9.9", true}, {"1.0.0", "0.99.99", true}, {"0.4.2", "0.4.2", false}, {"0.4.1", "0.4.2", false}, {"0.4.2", "0.5.0", false},
		{"0.5.0", "dev", false}, {"", "0.4.2", false}, {"0.5", "0.4.2", false}, {"0.4.2", "0.0.0", true}, {"dev", "0.0.0", false}} {
		if Newer(x.a, x.b) != x.want {
			t.Errorf("%q newer than %q: %v", x.a, x.b, !x.want)
		}
	}
}

func TestLatest(t *testing.T) {
	to := ""
	at := site(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" || r.Host != "github.com" || r.URL.Path != "/theimpossibleastronaut/dwaalspoor-vpn/releases/latest" || strings.ContainsAny(r.UserAgent(), "0123456789") {
			t.Error("request:", r.Method, r.Host, r.URL, r.UserAgent())
		}
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	})
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "github.com:443" {
			t.Error("it goes to", addr)
		}
		return new(net.Dialer).DialContext(ctx, network, strings.Replace(at, "example.com", "127.0.0.1", 1))
	}
	if _, err := Latest(t.Context(), dial); err == nil {
		t.Fatal("somebody without the certificate of GitHub can answer")
	}
	old := latestTLS
	latestTLS = &tls.Config{RootCAs: reseedTLS.RootCAs, ServerName: "example.com"}
	defer func() { latestTLS = old }()
	for loc, want := range map[string]string{Home + "/releases/tag/v1.22.3": "1.22.3", Home + "/releases": "", "": "", Home + "/releases/tag/v1.2.3\x1b[2K": "", Home + "/releases/tag/v1.2.3-rc1": "",
		"https://github.com/somebody/else/releases/tag/v9.9.9": "", Home + "/releases/tag/v1.2": "", Home + "/releases/tag/v1.2.99999999999999999999": ""} {
		to = loc
		if v, err := Latest(t.Context(), dial); v != want || (err == nil) != (want != "") {
			t.Errorf("%q gives %q, %v", loc, v, err)
		}
	}
}

// Without an exit GitHub sees who asks. So that only happens when there really is none,
// and never when the owner chose one.
func TestLookForUpdate(t *testing.T) {
	asked, direct := 0, false
	oldLatest, oldWait, oldVersion := latest, discovery, Version
	latest = func(_ context.Context, dial func(context.Context, string, string) (net.Conn, error)) (string, error) {
		asked, direct = asked+1, dial == nil
		return "0.5.0", nil
	}
	Version = "0.4.2"
	defer func() { latest, discovery, Version = oldLatest, oldWait, oldVersion }()
	x := newNet(t, 0)
	n := x.start("client", false, func(c *config.Config) {})
	if n.lookForUpdate(); asked != 0 {
		t.Fatal("it did not look for an exit first")
	}
	discovery = 0
	if err := n.Cfg.Set("vpn.exit", "home.dwaalspoor"); err != nil {
		t.Fatal(err)
	}
	if n.lookForUpdate(); asked != 0 {
		t.Fatal("it goes around the exit of the owner")
	}
	n.Cfg.Set("vpn.exit", "auto")
	n.Cfg.Set("node.update_check", "false")
	if n.lookForUpdate(); asked != 0 || n.Status().Update != "" {
		t.Fatal("it is switched off")
	}
	n.Cfg.Set("node.update_check", "true")
	n.lookForUpdate()
	n.lookForUpdate()
	if s := n.Status(); asked != 1 || !direct || s.Update != "0.5.0" {
		t.Fatal(asked, direct, s.Update)
	}
	n.mu.Lock()
	n.newest = Version
	n.mu.Unlock()
	if n.Status().Update != "" { // after the update
		t.Fatal("still telling")
	}
	n.St.Put("update-at", make([]byte, 8))
	n.mu.Lock()
	n.exitHash = n.svcK.Hash
	n.mu.Unlock()
	if n.lookForUpdate(); asked != 1+1 || direct {
		t.Fatal("not through the exit", asked, direct)
	}
}
