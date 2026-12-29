package vnet

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Two parts accept traffic for every address, and connect it again somewhere
// else: the exit (from the overlay to the internet) and the gateway (from other
// devices into the overlay). This is what they share.

// ends reads who wants to talk to whom.
func ends(id stack.TransportEndpointID) (from netip.Addr, to netip.AddrPort) {
	from, _ = netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	a, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return from, netip.AddrPortFrom(a, id.LocalPort)
}

// forwardTCP makes the outside connection first, so that the client gets an
// honest "connection refused".
func forwardTCP(r *tcp.ForwarderRequest, done func(), dial func() (net.Conn, error)) {
	defer done()
	out, err := dial()
	if err != nil {
		r.Complete(true)
		return
	}
	defer out.Close()
	in := acceptTCP(r)
	if in == nil {
		return
	}
	defer in.Close()
	splice(in, out)
}

func acceptTCP(r *tcp.ForwarderRequest) net.Conn {
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return nil
	}
	r.Complete(false)
	return gonet.NewTCPConn(&wq, ep)
}

func acceptUDP(r *udp.ForwarderRequest) net.Conn {
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return nil
	}
	return gonet.NewUDPConn(&wq, ep)
}

// forwardUDP copies datagrams both ways until nothing came for two minutes.
func forwardUDP(in net.Conn, done func(), dial func() (net.Conn, error)) {
	defer done()
	defer in.Close()
	out, err := dial()
	if err != nil {
		return
	}
	defer out.Close()
	cp := func(dst, src net.Conn) {
		b := make([]byte, 65536)
		for {
			src.SetReadDeadline(time.Now().Add(2 * time.Minute))
			k, err := src.Read(b)
			if err != nil {
				break
			}
			if _, err := dst.Write(b[:k]); err != nil {
				break
			}
		}
		dst.Close()
		src.Close()
	}
	var wg sync.WaitGroup
	wg.Go(func() { cp(out, in) })
	wg.Go(func() { cp(in, out) })
	wg.Wait()
}
