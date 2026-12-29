package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
)

// site is a reseed server with a certificate that only this test trusts.
func site(t *testing.T, h http.HandlerFunc) string {
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	s.StartTLS()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	old := reseedTLS
	reseedTLS = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	t.Cleanup(func() { s.Close(); reseedTLS = old })
	_, port, _ := strings.Cut(strings.TrimPrefix(s.URL, "https://"), ":")
	return "example.com:" + port
}

func toLocal(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func TestReseedFile(t *testing.T) {
	good := `{"format":1,"network":"lab","identity_pow_bits":1,"seeds":["[2001:db8::1]:4567#` + strings.Repeat("a", 52) + `"]}`
	body, code := good, 200
	host := site(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != ReseedPath || !strings.HasPrefix(r.UserAgent(), "dwaalspoor-vpn") || strings.ContainsAny(r.UserAgent(), "0123456789") {
			t.Error("request:", r.URL, r.UserAgent())
		}
		if code == 302 {
			http.Redirect(w, r, "https://evil.example.com/", 302)
			return
		}
		w.WriteHeader(code)
		w.Write([]byte(body))
	})
	get := func() error { _, err := FetchReseed(t.Context(), host, "auto", toLocal); return err }
	hash := ident.Hash{1, 2, 3}.String()
	body = strings.Replace(good, strings.Repeat("a", 52), hash, 1)
	if err := get(); err != nil {
		t.Fatal(err)
	}
	fine := body
	body = strings.Replace(fine, `"format":1,`, `"format":1,"new_in_version_9":{"x":1},`, 1)
	if err := get(); err != nil {
		t.Error("a field from a newer version must not hurt:", err)
	}
	for name, b := range map[string]string{
		"html": "<html>", "empty": "", "no seeds": `{"format":1,"network":"lab","seeds":[]}`, "format": strings.Replace(fine, `"format":1`, `"format":7`, 1),
		"bad hash":  strings.Replace(fine, hash, "abc", 1),
		"no hash":   strings.Replace(fine, "#"+hash, "", 1),
		"escape":    strings.Replace(fine, "[2001", `\u001b[31m[2001`, 1),
		"too large": strings.Repeat(" ", 70<<10) + fine,
	} {
		if body = b; !errors.Is(get(), ErrReseedFile) {
			t.Error("accepted:", name)
		}
	}
	body, code = fine, 404
	if !errors.Is(get(), ErrReseedFile) {
		t.Error("404 accepted")
	}
	if code = 302; !errors.Is(get(), ErrReseedFile) {
		t.Error("a redirect was followed")
	}
	reseedTLS = &tls.Config{MinVersion: tls.VersionTLS13} // the certificate is not trusted any more
	if code = 200; !errors.Is(get(), ErrReseedDown) {
		t.Error("a false certificate was accepted")
	}
}

func TestReseedNames(t *testing.T) {
	for in, want := range map[string]string{"https://Seeds.Example.org/": "seeds.example.org", " a.nl ": "a.nl", "a.nl:8443": "a.nl:8443",
		"localhost": "", "http://a.nl": "", "a.nl/x": "", "a.nl@evil.org": "", "a b.nl": "", "": "", "1.2.3.4:99999999": ""} {
		if got, err := CleanReseed(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
}

// A newcomer with only a reseed server finds the network. One that is given
// seeds, or is a seed, never contacts it. A list for another network is refused.
func TestReseedStart(t *testing.T) {
	x := newNet(t, 4)
	seed := x.seed
	r := Reseed{Format: 1, Network: x.nodes[0].Cfg.Network.ID, PowBits: 1, Seeds: []string{seed}}
	var asked atomic.Int32
	host := site(t, func(w http.ResponseWriter, _ *http.Request) { asked.Add(1); json.NewEncoder(w).Encode(r) })
	testLookup = toLocal
	defer func() { testLookup = nil }()

	x.start("knows a seed", false, func(c *config.Config) { c.Network.Reseed = host })
	time.Sleep(time.Second)
	if asked.Load() != 0 {
		t.Fatal("the reseed server was asked although a seed was set")
	}
	x.seed = ""
	n := x.start("newcomer", false, func(c *config.Config) { c.Network.Reseed = host })
	wait(t, "ready through the reseed server", 40*time.Second, func() bool { return n.Status().State == "ready" })
	if k := asked.Load(); k != 1 {
		t.Error("asked", k, "times")
	}
	other := x.start("other", false, func(c *config.Config) { c.Network.Reseed = host; c.Network.ID = "somewhere else" })
	wait(t, "refusal", 10*time.Second, func() bool {
		other.mu.Lock()
		defer other.mu.Unlock()
		return errors.Is(other.reseedErr, ErrReseedOther)
	})
}
