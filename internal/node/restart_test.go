package node

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/tunnel"
)

// A node that stops says goodbye, and that makes the difference between a
// restart that nobody notices and one that takes everybody twenty seconds.
func TestGoodbye(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hallo") }))
	defer web.Close()
	x := newNet(t, 6)
	srv := x.start("server", false, func(c *config.Config) {
		c.Node.Hostname = "marty"
		c.Services = []config.Service{{Name: "web", Port: 80, Proto: "tcp", Target: web.Listener.Addr().String()}}
	})
	cli := x.start("client", false, func(c *config.Config) { c.Participate.Enabled = false })
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(srv) && ready(cli) && srv.Name().Status == "active" })
	visit := func(patience time.Duration) error {
		hc := cli.httpClient()
		hc.Timeout = patience
		r, err := hc.Get("http://marty.dwaalspoor/")
		if err == nil {
			_, err = io.ReadAll(r.Body)
			r.Body.Close()
		}
		return err
	}
	wait(t, "site", 30*time.Second, func() bool { return visit(5*time.Second) == nil })

	// The server restarts.
	st := time.Now()
	srv.Close()
	again, err := Start(context.Background(), srv.Cfg, srv.St, srv.Log, false)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	srv = again
	if err := visit(15 * time.Second); err != nil {
		t.Fatal("the visitor waits too long:", err)
	}
	t.Logf("back after %v", time.Since(st))

	// Relays leave. The neighbours tell it to the owners of the tunnels, also
	// where it was not the first hop. When a message gets lost, for example
	// because two neighbours leave together, the tunnel tests find it.
	quick := 0
	for _, relay := range x.nodes[1:4] {
		h := relay.rk.Hash
		through := func() (n int) {
			for _, p := range []*tunnel.Pool{srv.svcP, srv.cliP, srv.explore, cli.svcP, cli.cliP, cli.explore} {
				in, out := p.Tunnels()
				for _, tu := range append(in, out...) {
					for _, hop := range tu.Hops {
						if tu.Alive() && hop.Info.Hash() == h {
							n++
						}
					}
				}
			}
			return
		}
		before := through()
		relay.Close()
		left := time.Now()
		wait(t, "tunnels without that relay", 25*time.Second, func() bool { return through() == 0 })
		if d := time.Since(left); d < time.Second {
			quick++
		}
		t.Logf("%d tunnels moved", before)
		time.Sleep(time.Second)
	}
	if quick < 2 {
		t.Error("nobody passed on that a relay left")
	}
	wait(t, "tunnels after that", 20*time.Second, func() bool { return ready(srv) && ready(cli) })
	wait(t, "site after that", 25*time.Second, func() bool { return visit(5*time.Second) == nil })
}
