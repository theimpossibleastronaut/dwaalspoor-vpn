package node

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/store"
	"dwaalspoor-vpn/internal/tunnel"
	"dwaalspoor-vpn/internal/vnet"
)

// With three other nodes nothing may be built, not even tunnels without hops.
// With the fourth everything starts by itself.
func TestTooFewNodes(t *testing.T) {
	x := newNet(t, 2)
	n := x.start("client", false, func(c *config.Config) { c.Participate.Enabled = false; c.Tunnels.InHops, c.Tunnels.OutHops = 0, 0 })
	wait(t, "three nodes known", 10*time.Second, func() bool { k, _ := n.TM.Available(); return k == 3 })
	if s := n.Status(); s.State != "connecting" || s.Problem != "searching" {
		t.Fatal("right after the start it should still be searching:", s.State, s.Problem)
	}
	wait(t, "error", tunnel.SearchTime+5*time.Second, func() bool { return n.Status().State == "error" })
	s := n.Status()
	if s.Problem != "few_nodes" || s.Available != 3 || s.Needed != 4 || s.Light != "red" || s.Tunnels != 0 || s.Ready {
		t.Fatalf("%+v", s)
	}
	start := time.Now()
	var few *tunnel.TooFewError
	if _, err := n.Net.Dial(x.ctx, "marty.dwaalspoor", 80); !errors.As(err, &few) {
		t.Fatal("dial:", err)
	}
	if _, err := n.Ping(x.ctx, "marty.dwaalspoor", 1); !errors.As(err, &few) {
		t.Fatal("ping:", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatal("the error took", d)
	}
	x.start("relay4", false, func(c *config.Config) {})
	wait(t, "ready with four", 40*time.Second, func() bool { return n.Status().State == "ready" })
}

// Without UPnP the port must never change, and the check must tell the truth.
func TestFixedPort(t *testing.T) {
	x := newNet(t, 4)
	var dir string
	n := x.start("home", false, func(c *config.Config) { dir = filepath.Dir(c.Path()) })
	p := n.PortInfo()
	if p.UPnP || p.Port < 20000 || p.Port >= 32768 || p.Port != p.Open {
		t.Fatalf("%+v", p)
	}
	wait(t, "enough peers", 20*time.Second, func() bool { return len(n.Link.Peers()) >= 3 })
	r, err := n.CheckPort(x.ctx)
	if err != nil || !r.OK || r.Asked != 3 || r.Yes != 3 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := n.CheckPort(x.ctx); err != ErrTooSoon {
		t.Fatal("no limit on checks:", err)
	}
	restart := func() *Node {
		x.nodes = x.nodes[:len(x.nodes)-1]
		n.Close()
		n.St.Close()
		c, err := config.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		*c = *n.Cfg
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if n, err = Start(x.ctx, c, st, n.Log, false); err != nil {
			t.Fatal(err)
		}
		x.nodes = append(x.nodes, n)
		return n
	}
	if n = restart(); n.PortInfo().Port != p.Port || n.Link.Port() != p.Port {
		t.Fatal("other port after a restart", n.PortInfo().Port, p.Port)
	}
	// Another program takes the port while we are away.
	n.Link.Close()
	other, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", p.Port))
	if err != nil {
		t.Fatal(err)
	}
	n = restart()
	if q := n.PortInfo(); q.Port != p.Port || q.Open == p.Port {
		t.Fatalf("taken port: %+v", q)
	}
	if _, err := n.CheckPort(x.ctx); err != ErrPortTaken {
		t.Fatal(err)
	}
	other.Close()
	if n = restart(); n.Link.Port() != p.Port {
		t.Fatal("did not go back to its own port")
	}
}

// A program without proxy settings and without a driver opens a site.
func TestLoopback(t *testing.T) {
	probe, err := net.ListenPacket("udp4", vnet.LoopDNS.String()+":53")
	if err != nil {
		t.Skip("cannot use port 53 here:", err)
	}
	probe.Close()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hallo") }))
	defer web.Close()
	x := newNet(t, 5)
	srv := x.start("server", false, func(c *config.Config) {
		c.Services = []config.Service{{Name: "web", Port: 18080, Proto: "tcp", Target: web.Listener.Addr().String()}}
	})
	n := x.start("client", false, func(c *config.Config) {
		c.VPN.Adapter, c.VPN.ManageDNS, c.VPN.LoopPorts = "loopback", false, []int{18080}
	})
	if m := n.Status().Mode; m != "loopback" {
		t.Fatal(m)
	}
	wait(t, "tunnels", 30*time.Second, func() bool { return ready(n) && ready(srv) })
	name := srv.svcK.Hash.String() + ".dwaalspoor."
	var ip net.IP
	wait(t, "name", 30*time.Second, func() bool { ip = lookup(t, name); return ip != nil })
	if ip[0] != 127 || ip[1] != 19 {
		t.Fatal(ip)
	}
	r, err := http.Get(fmt.Sprintf("http://%s:18080/", ip))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if b, _ := io.ReadAll(r.Body); string(b) != "hallo" {
		t.Fatal(string(b))
	}
	if ip := lookup(t, "example.com."); ip != nil && ip[0] == 127 {
		t.Fatal("ordinary names must not end up in the overlay", ip)
	}
}

// lookup asks over TCP: Wine answers UDP from another address.
func lookup(t *testing.T, name string) net.IP {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp4", vnet.LoopDNS.String()+":53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil
	}
	b = make([]byte, binary.BigEndian.Uint16(l[:]))
	io.ReadFull(c, b)
	if m.Unpack(b) != nil || len(m.Answers) == 0 {
		return nil
	}
	a := m.Answers[0].Body.(*dnsmessage.AResource).A
	return net.IP(a[:])
}

// Somebody's first network: three nodes in total. It works only after the owner
// says so, at once, and it keeps saying that it is small.
func TestThreeNodes(t *testing.T) {
	x := newNet(t, 0)
	three := func(c *config.Config) { c.Tunnels.InHops, c.Tunnels.OutHops = 3, 3 }
	srv, n := x.start("server", false, three), x.start("client", false, three)
	wait(t, "error", tunnel.SearchTime+5*time.Second, func() bool { return n.Status().State == "error" && srv.Status().State == "error" })
	for _, y := range []*Node{srv, n} {
		if restart, err := y.SetConfig("network.min_nodes", "2"); err != nil || restart {
			t.Fatal(restart, err)
		}
	}
	wait(t, "ready", 20*time.Second, func() bool { return n.Status().State == "ready" && ready(srv) })
	s := n.Status()
	if !s.Small || s.InHops != 2 || s.OutHops != 2 || s.Needed != 2 || s.Problem != "" {
		t.Fatalf("%+v", s)
	}
	wait(t, "ping", 30*time.Second, func() bool {
		r, err := n.Ping(x.ctx, srv.svcK.Hash.String(), 1)
		return err == nil && r.Relays == 4
	})
	if _, err := n.SetConfig("network.min_nodes", "0"); err == nil {
		t.Fatal("0 other nodes accepted")
	}
}
