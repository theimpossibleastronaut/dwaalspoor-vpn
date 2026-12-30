package node

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/link"
	"dwaalspoor-vpn/internal/tunnel"
	"dwaalspoor-vpn/internal/wire"
)

func addrsOf(n *Node) []netip.AddrPort { return []netip.AddrPort{addrOf(n)} }

func addrOf(n *Node) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(n.Link.Port()))
}

func TestAttacks(t *testing.T) {
	x := newNet(t, 6)
	a := x.start("victim", false, func(c *config.Config) {})
	evil := x.start("evil", false, func(c *config.Config) {})
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(a) && ready(evil) })
	ctx, cancel := context.WithTimeout(x.ctx, 100*time.Second)
	defer cancel()

	// 1. Interception: the address of one router, the hash of another. The link that
	// they already have must survive it, with the tunnels on it.
	if _, err := evil.Link.Connect(ctx, link.Target{Hash: a.rk.Hash, Addrs: []netip.AddrPort{addrOf(a)}}); err != nil {
		t.Fatal(err)
	}
	fake := ident.NewRouter()
	if _, err := evil.Link.Connect(ctx, link.Target{Hash: fake.Hash, Addrs: []netip.AddrPort{addrOf(a)}}); err == nil {
		t.Fatal("connected to the wrong router")
	} else {
		fmt.Println("---- interception:", err)
	}
	time.Sleep(200 * time.Millisecond) // until the other side notices that we hung up
	if a.Link.Peer(evil.rk.Hash) == nil {
		t.Fatal("a call to the wrong router broke a good link")
	}

	// 2. A forged router record, and a real one without proof of work.
	raw := append([]byte(nil), evil.info.Load().Encode()...)
	raw[100] ^= 1
	p, err := evil.Link.Connect(ctx, link.Target{Hash: a.rk.Hash, Addrs: []netip.AddrPort{addrOf(a)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Request(ctx, rpcAnnounce, raw); err == nil {
		t.Fatal("forged record accepted")
	}
	cheap := &wire.RouterInfo{NetID: a.netID, SigPub: fake.Sig.Public(), KEMPub: fake.KEM.Public(), Published: time.Now(), Caps: wire.CapRelay}
	for cheap.PowNonce = 0; cryptox.CheckIdentity(fake.Hash[:], cheap.PowNonce, 1); cheap.PowNonce++ {
	}
	cheap.Sign(fake)
	if a.DB.AddRouter(cheap, netip.MustParseAddr("192.0.2.1")) == nil {
		t.Fatal("router without proof of work accepted")
	}

	// Port 0 is nowhere. Asking others to dial it would only cost them something.
	if _, err := evil.Link.CheckReachable(ctx, p, 0); err == nil {
		t.Error("port 0 was tried")
	}

	// 3. Garbage: random cells, gateway packets and DHT fragments over a real link.
	for range 20000 {
		f := link.NewFrame(byte(1+rand.IntN(4)), rand.Uint32())
		for i := link.FrameHeader; i < 200; i++ {
			f[i] = byte(rand.Uint32())
		}
		p.Send(f)
	}
	for _, typ := range []byte{1, 2, 3, 4, rpcPeers, rpcAnnounce, rpcOpinions, tunnel.RPCBuild, 99} {
		for _, size := range []int{0, 1, 32, 5000} {
			c, stop := context.WithTimeout(ctx, 3*time.Second)
			p.Request(c, typ, cryptox.Random(size))
			stop()
		}
	}

	// The victim has just started: first wait until others can find it at all.
	wait(t, "destination published", 30*time.Second, func() bool { _, err := evil.Ping(ctx, a.svcK.Hash.String(), 1); return err == nil })

	// 4. A flood of UDP junk on the open port, from many sockets.
	stop := make(chan struct{})
	for range 8 {
		go func() {
			c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(addrOf(a)))
			if err != nil {
				return
			}
			defer c.Close()
			b := cryptox.Random(1200)
			for {
				select {
				case <-stop:
					return
				default:
				}
				for range 25 { // 8 senders, 20,000 packets or 200 Mbit per second
					b[rand.IntN(1200)]++
					b[0] |= 0xc0 // looks like the start of a QUIC handshake
					copy(b[1:], []byte{0, 0, 0, 1})
					c.Write(b)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	time.Sleep(500 * time.Millisecond)
	lost := 0
	r, err := evil.Ping(ctx, a.svcK.Hash.String(), 5)
	close(stop)
	if err != nil {
		t.Fatal("unreachable during the flood:", err)
	}
	for _, v := range r.RTT {
		if v < 0 {
			lost++
		}
	}
	fmt.Printf("---- ping during the flood: %v ms, lost %d\n", r.RTT, lost)
	if lost > 2 {
		t.Fatal("node gives in under a flood")
	}

	// 5. Replayed cells: record what a relay sends, and send it again.
	before := uint64(0)
	for _, n := range x.nodes {
		before += n.TM.Replayed.Load() + n.TM.Corrupt.Load()
	}
	in, _ := a.cliP.Tunnels()
	lease := in[0].Lease()
	pk := make([]byte, tunnel.PacketSize)
	pk[0] = 1
	evil.TM.Deliver(lease, pk) // an unknown session through a real tunnel: silently dropped
	if s := a.cli.Sessions(); len(s) != 0 {
		t.Fatal("junk opened a session")
	}

	// 6. Still healthy afterwards?
	if r, err = evil.Ping(ctx, a.svcK.Hash.String(), 3); err != nil || r.RTT[2] < 0 {
		t.Fatal("node is damaged after the attacks:", err)
	}
	st := a.Status()
	fmt.Printf("---- victim: refused %d, corrupt %d, throttled %d, ready %v\n", st.Refused, st.Corrupt, st.Throttled, st.Ready)
}

// TestCellReplay sends the same cell twice through a relay.
func TestCellReplay(t *testing.T) {
	x := newNet(t, 5)
	a := x.nodes[1]
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(a) })
	_, out := a.cliP.Tunnels()
	hop := out[0].FirstHop()
	var relay *Node
	for _, n := range x.nodes {
		if n.rk.Hash == hop {
			relay = n
		}
	}
	p := a.Link.Peer(hop)
	f := out[0].TestCell()
	g := append([]byte(nil), f...)
	bad := out[0].TestCell()
	bad[700] ^= 1 // tagging: one flipped bit
	r0, c0 := relay.TM.Replayed.Load(), relay.TM.Corrupt.Load()
	p.Send(f)
	p.Send(g)
	wait(t, "replayed cell dropped", 3*time.Second, func() bool { return relay.TM.Replayed.Load() > r0 })
	last := out[0].Hops[len(out[0].Hops)-1].Info.Hash()
	for _, n := range x.nodes {
		if n.rk.Hash == last {
			c0 = n.TM.Corrupt.Load()
			p.Send(bad)
			wait(t, "tagged cell is noise at the end of the tunnel", 3*time.Second, func() bool { return n.TM.Corrupt.Load() > c0 })
		}
	}
}
