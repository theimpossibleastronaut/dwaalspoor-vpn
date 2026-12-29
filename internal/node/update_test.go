package node

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"testing"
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
