package node

import (
	"context"
	"os"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
)

// TestPunch runs inside a network namespace, started by scripts/netns-test.py.
// The node it starts does not relay, so the router behind NAT never hears of it
// and cannot have opened a way in by itself.
func TestPunch(t *testing.T) {
	seed, home := os.Getenv("PUNCH_SEED"), os.Getenv("PUNCH_HOME")
	if seed == "" {
		t.Skip("only in the namespace test")
	}
	h, err := ident.ParseHash(home)
	if err != nil {
		t.Fatal(err)
	}
	x := &testNet{t: t, ctx: context.Background(), seed: seed}
	n := x.start("visitor", false, func(c *config.Config) {
		c.Network.ID, c.Network.PowBits, c.Participate.Enabled, c.Listen.Bind = "netns", 3, false, "10.50.0.1"
	})
	defer n.Close()
	wait(t, "record with introducers", 60*time.Second, func() bool { e := n.DB.Get(h); return e != nil && len(e.Info.Introducers) > 0 })
	if n.Link.Peer(h) != nil {
		t.Fatal("already connected: this proves nothing")
	}
	ctx, cancel := context.WithTimeout(x.ctx, 20*time.Second)
	defer cancel()
	p, err := n.Link.Connect(ctx, link.TargetOf(n.DB.Get(h).Info))
	if err != nil {
		t.Fatal("no hole: ", err)
	}
	wait(t, "connected through the hole to "+p.Remote.String(), time.Second, func() bool { return p.Alive() })
}
