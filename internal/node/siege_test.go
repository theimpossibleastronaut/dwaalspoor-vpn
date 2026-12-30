package node

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/session"
	"dwaalspoor-vpn/internal/wire"
)

// These tests ask one question: can somebody with a laptop and a home
// connection stop the network for others? Every attack here worked once.

type deaf struct{}

func (deaf) Frame(*link.Peer, byte, uint32, []byte) {}
func (deaf) Request(context.Context, *link.Peer, byte, []byte) ([]byte, error) {
	return nil, link.ErrRefused
}
func (deaf) PeerUp(*link.Peer) error { return nil }
func (deaf) PeerDown(*link.Peer)     {}

// ghost connects with a new identity, that did no work and offers nothing.
func ghost(t *testing.T, n *Node) *link.Transport {
	k := ident.NewRouter()
	i := &wire.RouterInfo{NetID: n.netID, SigPub: k.Sig.Public(), KEMPub: k.KEM.Public(), Published: time.Now(), Version: "9.9.9"}
	i.Sign(k)
	l, err := link.New(link.Options{Keys: k, NetID: n.netID, Bind: "127.0.0.1", MaxPeers: 10, AllowPrivate: true, Info: func() *wire.RouterInfo { return i }, Handler: deaf{}, Log: n.Log})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Somebody takes all places of the seed. Can a new node still join?
func TestSiegeSlots(t *testing.T) {
	x := newNet(t, 5)
	seed := x.nodes[0]
	wait(t, "network", 60*time.Second, func() bool { return ready(x.nodes[1]) })
	var wg sync.WaitGroup
	var in atomic.Int64
	todo := make(chan int, 700)
	for i := range 650 {
		todo <- i
	}
	close(todo)
	var mu sync.Mutex
	var all []*link.Transport
	for range 8 {
		wg.Go(func() {
			for range todo {
				g := ghost(t, seed)
				ctx, cancel := context.WithTimeout(x.ctx, 5*time.Second)
				if _, err := g.Connect(ctx, link.Target{Hash: seed.rk.Hash, Addrs: link.TargetOf(seed.info.Load()).Addrs}); err == nil {
					in.Add(1)
				} else if _, err := g.Connect(ctx, link.Target{Hash: seed.rk.Hash, Addrs: addrsOf(seed)}); err == nil {
					in.Add(1)
				}
				cancel()
				mu.Lock()
				all = append(all, g)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	defer func() {
		for _, g := range all {
			g.Close()
		}
	}()
	fmt.Printf("---- %d ghosts got in, the seed has %d links\n", in.Load(), len(seed.Link.Peers()))
	late := x.start("late", false, func(c *config.Config) {})
	wait(t, "a new node can still join", 40*time.Second, func() bool { return ready(late) })
	for _, n := range x.nodes[1:6] {
		if !ready(n) {
			t.Error("an old node lost its tunnels")
		}
	}
}

// One attacker fills the tables of all relays with tunnels that nobody uses.
func TestSiegeTunnels(t *testing.T) {
	x := newNet(t, 0)
	small := func(c *config.Config) { c.Participate.MaxTunnels = 200 }
	for i := range 6 {
		x.start(fmt.Sprintf("relay%d", i), false, small)
	}
	evil := x.start("evil", false, func(c *config.Config) { c.Participate.Enabled = false })
	wait(t, "network", 60*time.Second, func() bool { return ready(x.nodes[1]) && ready(evil) })
	relays := slices.Clone(x.nodes[1:7])
	ctx, stop := context.WithCancel(x.ctx)
	var built, failed atomic.Int64
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			for ctx.Err() == nil {
				path := []*wire.RouterInfo{}
				for _, i := range rand.Perm(6)[:5] {
					path = append(path, relays[i].info.Load())
				}
				if _, err := evil.TM.Build(ctx, nil, rand.IntN(2) == 0, path, 13*time.Minute); err == nil {
					built.Add(1)
				} else {
					failed.Add(1)
				}
			}
		})
	}
	defer func() { stop(); wg.Wait() }()
	full := func() (s string) {
		for _, n := range relays {
			c, _ := n.TM.Counts()
			s += fmt.Sprint(c, " ")
		}
		return
	}
	for range 8 {
		time.Sleep(5 * time.Second)
		fmt.Printf("---- attacker built %d, failed %d, relays hold %s\n", built.Load(), failed.Load(), full())
	}
	late := x.start("late", false, func(c *config.Config) { c.Participate.Enabled = false })
	// It does the same work as the attacker for its place, and waits after each refusal.
	// That takes 4 to 30 seconds on a fast computer. A slow one shares it with the attack.
	wait(t, "a new node gets tunnels during the attack", 2*time.Minute, func() bool { return ready(late) })
	fmt.Printf("---- attacker built %d, failed %d, relays hold %s\n", built.Load(), failed.Load(), full())
}

// A visitor opens sessions with a service and never answers.
func TestSiegeSilence(t *testing.T) {
	x := newNet(t, 6)
	srv := x.start("server", false, func(c *config.Config) {})
	evil := x.start("evil", false, func(c *config.Config) { c.Participate.Enabled = false })
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(srv) && ready(evil) })
	ctx, cancel := context.WithTimeout(x.ctx, 100*time.Second)
	defer cancel()
	wait(t, "destination published", 30*time.Second, func() bool { _, err := evil.Ping(ctx, srv.svcK.Hash.String(), 1); return err == nil })
	deaths := func(d time.Duration) (n int, sent uint64) {
		seen := map[any]bool{}
		end := time.Now().Add(d)
		s0 := srv.TM.OwnOut.Load()
		for time.Now().Before(end) {
			in, out := srv.svcP.Tunnels()
			for _, l := range append(in, out...) {
				seen[l] = true
			}
			time.Sleep(100 * time.Millisecond)
		}
		in, out := srv.svcP.Tunnels()
		return len(seen) - len(in) - len(out), (srv.TM.OwnOut.Load() - s0) / 1000
	}
	n, kb := deaths(15 * time.Second)
	fmt.Printf("---- before: %d tunnels of the service died in 15 s, it sent %d kB\n", n, kb)
	for range 20 {
		ep := &session.Endpoint{Keys: ident.NewDest(), Resolve: evil.leaseSet, Pool: evil.cliP, Log: evil.Log}
		ep.Run(ctx)
		c, stop := context.WithTimeout(ctx, 200*time.Millisecond)
		ep.Session(c, srv.svcK.Hash) // the answer goes to another endpoint: from here on it is silent
		stop()
	}
	n, kb = deaths(30 * time.Second)
	fmt.Printf("---- with 20 silent visitors: %d tunnels died in 30 s, it sent %d kB\n", n, kb)
	if n > 3 || kb > 450 {
		t.Error("silent visitors break the tunnels of a service, or make it send a lot")
	}
}

// Somebody opens far more sessions than a service can handle. Can a new visitor
// still get in?
func TestSiegeKnocking(t *testing.T) {
	x := newNet(t, 6)
	srv := x.start("server", false, func(c *config.Config) {})
	evil := x.start("evil", false, func(c *config.Config) { c.Participate.Enabled = false })
	guest := x.start("guest", false, func(c *config.Config) { c.Participate.Enabled = false })
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(srv) && ready(evil) && ready(guest) })
	ctx, cancel := context.WithTimeout(x.ctx, 150*time.Second)
	defer cancel()
	wait(t, "destination published", 30*time.Second, func() bool { _, err := evil.Ping(ctx, srv.svcK.Hash.String(), 1); return err == nil })
	srv.svc.Limit(5, 10) // so that this test does not need a server full of attackers
	var tries atomic.Int64
	stop := make(chan struct{})
	for range 6 {
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				ep := &session.Endpoint{Keys: ident.NewDest(), Resolve: func(ctx context.Context, h ident.Hash, _ bool) (*wire.LeaseSet, error) {
					l, err := evil.leaseSet(ctx, h, false)
					if err == nil { // he saves himself the work
						c := *l
						c.PowBits = session.PowBits
						l = &c
					}
					return l, err
				}, Pool: evil.cliP, Log: evil.Log}
				c, done := context.WithCancel(ctx)
				ep.Run(c)
				s, end := context.WithTimeout(c, 60*time.Millisecond)
				ep.Session(s, srv.svcK.Hash)
				end()
				done()
				tries.Add(1)
			}
		}()
	}
	time.Sleep(15 * time.Second)
	n := srv.svc.Refused.Load()
	fmt.Printf("---- %d attempts, %d refused, a visitor needs %d bits now\n", tries.Load(), n, srv.svc.Need())
	if n == 0 {
		t.Error("this is not an attack")
	}
	begin := time.Now()
	s, end := context.WithTimeout(ctx, 40*time.Second)
	_, err := guest.cli.Session(s, srv.svcK.Hash)
	end()
	close(stop)
	fmt.Printf("---- a guest got in after %.1fs (%v)\n", time.Since(begin).Seconds(), err)
	if err != nil {
		t.Error("no visitor gets in")
	}
}

// A neighbour sends messages that cost us more than him. Does the rest still work?
func TestSiegeNoise(t *testing.T) {
	x := newNet(t, 6)
	srv := x.start("server", false, func(c *config.Config) {})
	cli := x.start("client", false, func(c *config.Config) { c.Participate.Enabled = false })
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(srv) && ready(cli) })
	ctx, cancel := context.WithTimeout(x.ctx, 100*time.Second)
	defer cancel()
	wait(t, "destination published", 30*time.Second, func() bool { _, err := cli.Ping(ctx, srv.svcK.Hash.String(), 1); return err == nil })
	lost := func() (n int) {
		r, err := cli.Ping(ctx, srv.svcK.Hash.String(), 10)
		if err != nil {
			return 10
		}
		for _, v := range r.RTT {
			if v < 0 {
				n++
			}
		}
		return
	}
	stop := make(chan struct{})
	var sent atomic.Int64
	for i, v := range x.nodes[:7] {
		g := ghost(t, v)
		defer g.Close()
		p, err := g.Connect(ctx, link.Target{Hash: v.rk.Hash, Addrs: addrsOf(v)})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				for range 20 {
					f := link.NewFrame(link.KindBroken, rand.Uint32())
					if i%2 == 0 {
						f = link.NewFrame(link.KindRouter, 0)
						f[link.FrameHeader] = 2 // a fragment of a question for the DHT
						f[link.FrameHeader+10], f[link.FrameHeader+12] = 1, 200
						f[link.FrameHeader+1] = byte(rand.Uint32())
						f[link.FrameHeader+2] = byte(rand.Uint32())
					}
					p.Send(f)
					sent.Add(1)
				}
				for range 4 {
					go func() {
						c, end := context.WithTimeout(ctx, time.Second)
						p.Request(c, rpcPeers, nil)
						end()
					}()
				}
				time.Sleep(5 * time.Millisecond)
			}
		}()
	}
	time.Sleep(2 * time.Second)
	n := lost()
	close(stop)
	fmt.Printf("---- %d messages, %d of 10 pings lost\n", sent.Load(), n)
	if n > 2 {
		t.Error("noise of a neighbour stops the others")
	}
}
