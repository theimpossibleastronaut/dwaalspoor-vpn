package vnet

import (
	"encoding/binary"
	"net/netip"

	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/session"
)

// The overlay itself is IPv6: an address there is derived from the hash and
// proves itself. Some systems have IPv6 switched off and some programs only
// know IPv4, so every destination also gets a local IPv4 alias in 198.19.0.0/16.
//
// An alias only has a meaning on this computer. On the wire the addresses are
// replaced by two constants ("sender" and "receiver"), and the other side puts
// in its own aliases. So nobody learns which aliases we use.
var (
	svc4         = netip.MustParseAddr("198.18.77.3") // our own services
	wireSender   = netip.MustParseAddr("198.18.0.1")
	wireReceiver = netip.MustParseAddr("198.18.0.2")
	aliasNet     = netip.MustParsePrefix("198.19.0.0/16")
)

// alias4 returns the IPv4 alias of a destination. It starts from the hash, so
// it is usually the same after a restart.
func (n *Net) alias4(h ident.Hash) netip.Addr {
	if h == n.o.Svc.Keys.Hash {
		return svc4
	}
	n.mu.RLock()
	a, ok := n.alias[h]
	n.mu.RUnlock()
	if ok {
		return a
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.alias) >= 60000 {
		clear(n.alias)
		clear(n.unalias)
	}
	for i := binary.BigEndian.Uint16(h[30:]); ; i++ {
		if i == 0 || i == 0xffff {
			continue
		}
		a = netip.AddrFrom4([4]byte{198, 19, byte(i >> 8), byte(i)})
		if _, used := n.unalias[a]; !used {
			n.alias[h], n.unalias[a] = a, h
			return a
		}
	}
}

func (n *Net) hashOf4(a netip.Addr) (ident.Hash, bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	h, ok := n.unalias[a]
	return h, ok
}

// send4 replaces the local addresses and sends the packet to destination h.
func send4(ep *session.Endpoint, h ident.Hash, b []byte) {
	rewrite4(b, 12, wireSender)
	rewrite4(b, 16, wireReceiver)
	ep.Send(h, session.KindIP, b)
}

// receive4 checks the constants and puts our own addresses in.
func (n *Net) receive4(from ident.Hash, i *info, b []byte, to netip.Addr) bool {
	if i.src != wireSender || i.dst != wireReceiver {
		return false
	}
	i.src, i.dst = n.alias4(from), to
	rewrite4(b, 12, i.src)
	rewrite4(b, 16, i.dst)
	return true
}
