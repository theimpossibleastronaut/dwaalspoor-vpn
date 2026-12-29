package node

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/store"
)

type testNet struct {
	t     *testing.T
	ctx   context.Context
	seed  string
	nodes []*Node
}

func newNet(t *testing.T, relays int) *testNet {
	ctx, cancel := context.WithCancel(context.Background())
	x := &testNet{t: t, ctx: ctx}
	s := x.start("seed", true, func(c *config.Config) {})
	x.seed = fmt.Sprintf("127.0.0.1:%d#%s", s.Link.Port(), s.rk.Hash)
	for i := range relays {
		x.start(fmt.Sprintf("relay%d", i), false, func(c *config.Config) {})
	}
	t.Cleanup(func() {
		for _, n := range x.nodes {
			n.Close()
			n.St.Close()
		}
		cancel()
		x.nodes = nil
		debug.FreeOSMemory() // the race detector needs a lot, and the next network comes now
	})
	return x
}

func (x *testNet) start(name string, seed bool, f func(*config.Config)) *Node {
	x.t.Helper()
	dir := x.t.TempDir()
	c, err := config.Load(dir)
	if err != nil {
		x.t.Fatal(err)
	}
	c.Network.PowBits = 1
	c.Dev.AllowPrivate = true
	c.VPN.Adapter, c.Socks.Enabled, c.Listen.UPnP, c.Network.Reseed = "none", false, false, ""
	c.Listen.Bind = "127.0.0.1"
	c.Tunnels.Cover = true
	c.Tunnels.InHops, c.Tunnels.OutHops = 2, 2
	c.Participate.Bandwidth = 1000
	c.Node.Redact = false
	if x.seed != "" {
		c.Network.Seeds = []string{x.seed}
	}
	f(c)
	st, err := store.Open(dir)
	if err != nil {
		x.t.Fatal(err)
	}
	lv := logx.Warn
	if os.Getenv("DEBUG") != "" && (name == "client" || name == "server") {
		lv = logx.Debug
	} else if testing.Verbose() {
		lv = logx.Info
	}
	n, err := Start(x.ctx, c, st, logx.New(prefix{x.t, name}, lv, false), seed)
	if err != nil {
		x.t.Fatal(err)
	}
	x.nodes = append(x.nodes, n)
	return n
}

type prefix struct {
	t *testing.T
	n string
}

func (p prefix) Write(b []byte) (int, error) {
	fmt.Printf("%-8s %s", p.n, b)
	return len(b), nil
}

func wait(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	start := time.Now()
	for !f() {
		if time.Since(start) > d {
			t.Fatalf("timeout: %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Printf("---- %s after %.1fs\n", what, time.Since(start).Seconds())
}

func ready(n *Node) bool {
	in, out := n.svcP.Tunnels()
	in2, out2 := n.cliP.Tunnels()
	return len(in) > 0 && len(out) > 0 && len(in2) > 0 && len(out2) > 0
}

func (n *Node) httpClient() *http.Client {
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, a string) (net.Conn, error) {
		h, p, _ := net.SplitHostPort(a)
		var port uint16
		fmt.Sscan(p, &port)
		return n.Net.Dial(ctx, h, port)
	}}}
}

func TestNetwork(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.Write([]byte(strings.Repeat("dwaalspoor", 2<<20/10*5)))
			return
		}
		fmt.Fprint(w, "hallo vanaf ", r.Host)
	}))
	defer web.Close()
	x := newNet(t, 6)
	srv := x.start("server", false, func(c *config.Config) {
		c.Node.Hostname = "marty"
		c.Services = []config.Service{{Name: "web", Port: 80, Proto: "tcp", Target: web.Listener.Addr().String()}}
	})
	cli := x.start("client", false, func(c *config.Config) { c.Participate.Enabled = false })
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(srv) && ready(cli) })
	wait(t, "name active", 60*time.Second, func() bool { return srv.Name().Status == "active" })
	ctx, cancel := context.WithTimeout(x.ctx, 40*time.Second)
	defer cancel()
	h, err := cli.Resolve(ctx, "marty.net.dwaalspoor")
	if err != nil || h != srv.svcK.Hash {
		t.Fatal("resolve", err)
	}
	// The entrances that we know have moved. The second attempt must know that, the
	// third one starts after eight seconds.
	ls, err := cli.leaseSet(ctx, h, true)
	if err != nil {
		t.Fatal(err)
	}
	old := *ls
	old.Leases = slices.Clone(ls.Leases)
	for i := range old.Leases {
		old.Leases[i].Tunnel ^= 1
	}
	cli.mu.Lock()
	cli.leases[h] = &cachedLease{&old, time.Now()}
	cli.mu.Unlock()
	hc := cli.httpClient()
	st := time.Now()
	r, err := hc.Get("http://marty.dwaalspoor/")
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(st); d < 3*time.Second || d >= 8*time.Second {
		t.Error("with old entrances the first page took", d)
	}
	b, _ := io.ReadAll(r.Body)
	fmt.Printf("---- %q in %v\n", b, time.Since(st))
	if string(b) != "hallo vanaf marty.dwaalspoor" {
		t.Fatal("wrong page")
	}
	// A typing error must not break anything else.
	if _, err := hc.Get("http://bestaatniet.dwaalspoor/"); err == nil {
		t.Fatal("a name that does not exist gives a page")
	}
	hc = cli.httpClient() // without the open connection of before
	st = time.Now()
	r, err = hc.Get("http://marty.dwaalspoor/big")
	if err != nil {
		t.Fatal(err)
	}
	k, err := io.Copy(io.Discard, r.Body)
	d := time.Since(st).Seconds()
	fmt.Printf("---- %d bytes in %.2fs = %.1f Mbit/s (%v)\n", k, d, float64(k)*8/1e6/d, err)
	if k != 2<<20/10*50 {
		t.Fatal("download incomplete")
	}
	// Nothing else is reachable: other ports stay silent.
	c2, cancel2 := context.WithTimeout(x.ctx, 4*time.Second)
	defer cancel2()
	if c, err := cli.Net.Dial(c2, "marty.dwaalspoor", 22); err == nil {
		c.Close()
		t.Fatal("closed port is reachable")
	}
}

// slowSite serves a file in small pieces, so we can break things meanwhile.
func slowSite(t *testing.T, size int, pause time.Duration) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 32<<10)
		for i := range b {
			b[i] = byte(i * 7)
		}
		for n := 0; n < size; n += len(b) {
			if _, err := w.Write(b); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(pause)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func TestSurvivesFailures(t *testing.T) {
	web := slowSite(t, 8<<20, 60*time.Millisecond) // about 15 seconds
	x := newNet(t, 9)
	srv := x.start("server", false, func(c *config.Config) {
		c.Services = []config.Service{{Name: "web", Port: 80, Proto: "tcp", Target: web.Listener.Addr().String()}}
	})
	cli := x.start("client", false, func(c *config.Config) { c.Participate.Enabled = false })
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(srv) && ready(cli) })
	time.Sleep(3 * time.Second)
	r, err := cli.httpClient().Get("http://" + srv.svcK.Hash.String() + ".dwaalspoor/")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	var total atomic.Int64
	go func() {
		b := make([]byte, 64<<10)
		at := 0
		for {
			k, err := r.Body.Read(b)
			for i := range k {
				if b[i] != byte(((at+i)%(32<<10))*7) {
					done <- fmt.Errorf("corrupt data at %d", at+i)
					return
				}
			}
			at += k
			total.Store(int64(at))
			if err == io.EOF {
				err = nil
				done <- err
				return
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	t0 := time.Now()
	go func() {
		last := int64(-1)
		for range 700 {
			if cli.ctx.Err() != nil {
				return
			}
			if v := total.Load(); v != last {
				last = v
			} else {
				in, out := cli.cliP.Tunnels()
				si, so := srv.svcP.Tunnels()
				fmt.Printf("     %.1fs stall at %d kB, tunnels client %d/%d server %d/%d, sessions %d/%d\n", time.Since(t0).Seconds(), v>>10, len(in), len(out), len(si), len(so), len(cli.cli.Sessions()), len(srv.svc.Sessions()))
			}
			time.Sleep(500 * time.Millisecond)
		}
	}()
	time.Sleep(2 * time.Second)
	// Kill the first relays of the client, without any goodbye.
	killed := 0
	in, out := cli.cliP.Tunnels()
	for _, tn := range append(in, out...) {
		for _, n := range x.nodes[1:10] {
			if n.rk.Hash == tn.FirstHop() && killed < 2 && n.ctx.Err() == nil {
				fmt.Printf("---- killing relay %s at %d kB\n", n.rk.Hash.Short(), total.Load()>>10)
				n.stop()
				n.Link.Close()
				killed++
			}
		}
	}
	time.Sleep(4 * time.Second)
	fmt.Printf("---- client changes network at %d kB\n", total.Load()>>10)
	cli.Link.Rebind()
	cli.TM.Reset()
	time.Sleep(4 * time.Second)
	fmt.Printf("---- server changes network at %d kB\n", total.Load()>>10)
	srv.Link.Rebind()
	srv.TM.Reset()
	select {
	case err := <-done:
		if err != nil || total.Load() != 8<<20 {
			t.Fatal("download broke", total.Load(), err)
		}
	case <-time.After(70 * time.Second):
		t.Fatal("download stalled at ", total.Load())
	}
	fmt.Println("---- same TCP connection finished, data intact")
}

func TestExitAndServices(t *testing.T) {
	// The "clearnet" is a normal address of this machine: no stack routes loopback.
	clear := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "clearnet ziet ", r.RemoteAddr) }))
	if l, err := net.Listen("tcp4", ownAddress(t)+":0"); err == nil {
		clear.Listener = l
	}
	clear.Start()
	defer clear.Close()
	udp, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer udp.Close()
	go func() {
		b := make([]byte, 2000)
		for {
			n, a, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			udp.WriteTo(append([]byte("echo:"), b[:n]...), a)
		}
	}()
	x := newNet(t, 5)
	exit := x.start("exit", false, func(c *config.Config) { c.Exit.Enabled = true })
	friend := x.start("friend", false, func(c *config.Config) {})
	srv := x.start("server", false, func(c *config.Config) {
		c.Node.Hostname = "opa-big"
		c.Services = []config.Service{
			{Name: "private", Port: 22, Proto: "tcp", Target: clear.Listener.Addr().String(), Allow: []string{friend.cliK.Hash.String()}, ProxyProtocol: false},
			{Name: "echo", Port: 7, Proto: "udp", Target: udp.LocalAddr().String()}}
	})
	thief := x.start("thief", false, func(c *config.Config) {})
	wait(t, "tunnels", 60*time.Second, func() bool { return ready(srv) && ready(friend) && ready(thief) && ready(exit) })
	wait(t, "name", 40*time.Second, func() bool { return srv.Name().Status == "active" })

	// Exit: friend reaches a clearnet address through the exit.
	wait(t, "exit known", 30*time.Second, func() bool { _, _, ok := friend.PickExit(); return ok })
	h, _, _ := friend.PickExit()
	friend.exitFailed(h) // an exit is known before its entrances are: the first try may fail
	r, err := friend.httpClient().Get(clear.URL)
	if err != nil {
		t.Fatal("exit:", err)
	}
	b, _ := io.ReadAll(r.Body)
	fmt.Printf("---- through exit: %s\n", b)

	// Allow list.
	if r, err = friend.httpClient().Get("http://opa-big.dwaalspoor:22/"); err != nil {
		t.Fatal("friend is refused:", err)
	}
	ctx, cancel := context.WithTimeout(x.ctx, 5*time.Second)
	defer cancel()
	if c, err := thief.Net.Dial(ctx, "opa-big.dwaalspoor", 22); err == nil {
		c.Close()
		t.Fatal("a stranger got through the allow list")
	}

	// UDP service, from user space.
	c, err := thief.Net.DialUDP("opa-big.dwaalspoor", 7)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buf := make([]byte, 100)
	ok := false
	for range 5 {
		c.Write([]byte("knor"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if k, err := c.Read(buf); err == nil && string(buf[:k]) == "echo:knor" {
			ok = true
			break
		}
	}
	if !ok {
		t.Fatal("udp service does not answer")
	}

	// Stealing a name: the network refuses, and says so.
	thief.cfgMu.Lock()
	thief.Cfg.Node.Hostname = "opa-big"
	thief.cfgMu.Unlock()
	err = thief.claimName(x.ctx)
	fmt.Println("---- thief claims the name:", err)
	if err == nil || thief.Name().Status != "taken" {
		t.Fatal("name was stolen")
	}
	h, _ = friend.Resolve(x.ctx, "opa-big")
	if h != srv.svcK.Hash {
		t.Fatal("name points to the wrong destination")
	}
	// Own tools.
	p, err := friend.Ping(x.ctx, "opa-big", 2)
	if err != nil || p.RTT[0] < 0 {
		t.Fatal("ping", err)
	}
	if tr, err := friend.Trace(x.ctx, "opa-big"); err != nil || len(tr.Hops) != 2 || tr.Hops[1].RTT[0] < 0 {
		t.Fatal("trace", tr, err)
	}
}

func ownAddress(t *testing.T) string {
	l, _ := net.InterfaceAddrs()
	for _, a := range l {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			return n.IP.String()
		}
	}
	t.Skip("no network address")
	return ""
}
