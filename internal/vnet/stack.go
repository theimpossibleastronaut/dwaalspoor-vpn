package vnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"dwaalspoor-vpn/internal/session"
)

// userStack is a TCP/IP stack inside this process (gVisor netstack). Services
// and the exit run on it, so the kernel of the host never sees their packets
// and no firewall rule of the host can expose something by accident.
type userStack struct {
	s  *stack.Stack
	ep *channel.Endpoint
}

func newStack(open bool, addrs ...netip.Addr) (*userStack, error) {
	u := &userStack{
		s: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		}),
		ep: channel.New(1024, session.MTU, ""),
	}
	sack := tcpip.TCPSACKEnabled(true)
	u.s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	// gVisor's RACK recovery sends one segment per timeout after a longer outage,
	// which turns a hiccup of seconds into a crawl of minutes. Classic SACK
	// recovery does not. (Tailscale switched it off for a similar reason.)
	rack := tcpip.TCPRecovery(0)
	u.s.SetTransportProtocolOption(tcp.ProtocolNumber, &rack)
	// A route through six relays takes a few tenths of a second. After every lost
	// packet the old algorithm (Reno) needs minutes to get back to full speed there.
	cc := tcpip.CongestionControlOption("cubic")
	u.s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc)
	mod := tcpip.TCPModerateReceiveBufferOption(true)
	u.s.SetTransportProtocolOption(tcp.ProtocolNumber, &mod)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 512 << 10, Max: 6 << 20}
	u.s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 512 << 10, Max: 6 << 20}
	u.s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
	if err := u.s.CreateNIC(1, u.ep); err != nil {
		return nil, errors.New(err.String())
	}
	for _, a := range addrs {
		pa := tcpip.ProtocolAddress{Protocol: protoOf(a), AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}
		if err := u.s.AddProtocolAddress(1, pa, stack.AddressProperties{}); err != nil {
			return nil, errors.New(err.String())
		}
	}
	u.s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	if open { // the exit answers for every address
		u.s.SetPromiscuousMode(1, true)
		u.s.SetSpoofing(1, true)
	}
	return u, nil
}

func protoOf(a netip.Addr) tcpip.NetworkProtocolNumber {
	if a.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

func full(a netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}
}

func (u *userStack) inject(pkt []byte) {
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), pkt...))})
	if pkt[0]>>4 == 4 {
		u.ep.InjectInbound(ipv4.ProtocolNumber, p)
	} else {
		u.ep.InjectInbound(ipv6.ProtocolNumber, p)
	}
	p.DecRef()
}

// pump hands every outgoing packet to f.
func (u *userStack) pump(ctx context.Context, f func([]byte)) {
	for {
		p := u.ep.ReadContext(ctx)
		if p == nil {
			return
		}
		v := p.ToView()
		f(v.AsSlice())
		v.Release()
		p.DecRef()
	}
}

func (u *userStack) dial(ctx context.Context, from netip.Addr, to netip.AddrPort) (net.Conn, error) {
	return gonet.DialTCPWithBind(ctx, u.s, full(netip.AddrPortFrom(from, 0)), full(to), protoOf(to.Addr()))
}

func (u *userStack) dialUDP(from netip.Addr, to netip.AddrPort) (net.Conn, error) {
	l, r := full(netip.AddrPortFrom(from, 0)), full(to)
	return gonet.DialUDP(u.s, &l, &r, protoOf(to.Addr()))
}

func (u *userStack) listen(a netip.AddrPort) (net.Listener, error) {
	var wq waiter.Queue
	ep, terr := u.s.NewEndpoint(tcp.ProtocolNumber, protoOf(a.Addr()), &wq)
	if terr != nil {
		return nil, errors.New(terr.String())
	}
	// Like every server does. Without it the port stays taken as long as one
	// visitor of the previous listener is connected. gonet.ListenTCP cannot do this.
	ep.SocketOptions().SetReuseAddress(true)
	if terr = ep.Bind(full(a)); terr == nil {
		terr = ep.Listen(4096) // the same as gonet
	}
	if terr != nil {
		ep.Close()
		return nil, fmt.Errorf("listen tcp %s: %s", a, terr)
	}
	return gonet.NewTCPListener(u.s, &wq, ep), nil
}

func (u *userStack) listenUDP(a netip.AddrPort) (net.PacketConn, error) {
	l := full(a)
	return gonet.DialUDP(u.s, &l, nil, protoOf(a.Addr()))
}

func (u *userStack) close() {
	u.ep.Close()
	u.s.Close()
}
