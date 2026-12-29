package vnet

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/session"
)

// Aliases are a table that can be full. Who may not come in gets no place in it.
func TestClosedDoorCostsNothing(t *testing.T) {
	cfg, _ := config.Load(t.TempDir())
	keys := &session.Endpoint{Keys: ident.NewDest()}
	n := &Net{o: Options{Cfg: cfg, Svc: keys, Client: keys}, alias: map[ident.Hash]netip.Addr{}, unalias: map[netip.Addr]ident.Hash{},
		svcs: map[svcKey]*service{{protoUDP, 80}: {Service: config.Service{Allow: []string{"friend.dwaalspoor"}}}}}
	for _, port := range []uint16{80, 81} {
		n.fromServiceSession(&session.Session{Remote: ident.Hash{1}}, session.KindIP, udp4(wireSender.String(), wireReceiver.String(), 1000, port, nil))
	}
	if len(n.alias) != 0 || n.Blocked.Load() != 2 {
		t.Error("a stranger got an alias", n.alias, n.Blocked.Load())
	}
}

// A change of the services must not fail, or break a service, because a visitor
// is still connected to one of them.
func TestChangeServicesInUse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	cfg, _ := config.Load(t.TempDir())
	at, from := netip.MustParseAddr("fd5a::1"), netip.MustParseAddr("fd5a::2")
	server, err := newStack(false, at, svc4)
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	client, err := newStack(false, from)
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	go server.pump(ctx, client.inject)
	go client.pump(ctx, server.inject)
	n := &Net{o: Options{Cfg: cfg}, ctx: ctx, ns: server, svcA: at, svcs: map[svcKey]*service{}, allow: map[string]ident.Hash{}}

	set := func(what string, ports ...int) {
		t.Helper()
		var l []config.Service
		for _, p := range ports {
			l = append(l, config.Service{Name: "s", Port: p, Proto: "tcp", Target: echo.Addr().String()})
		}
		if err := n.SetServices(l); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	works := func(what string, c net.Conn) {
		t.Helper()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 5)
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
			t.Fatalf("%s: %q %v", what, b, err)
		}
	}
	visit := func(what string) net.Conn {
		t.Helper()
		d, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		c, err := client.dial(d, from, netip.AddrPortFrom(at, 80))
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		works(what, c)
		return c
	}

	set("start", 80)
	old := visit("first visitor")
	defer old.Close()
	set("add another", 80, 8080)
	works("the open connection", old)
	defer visit("new visitor").Close()
	set("remove", 8080)
	set("put back", 80, 8080)
	defer visit("after putting back").Close()
}
