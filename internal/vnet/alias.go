package vnet

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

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
//
// Visitors of our services get theirs from another network. The last numbers come
// from the hash, and that is easy to choose: a visitor could otherwise take the
// address that a program here has for somebody else.
var (
	svc4         = netip.MustParseAddr("198.18.77.3") // our own services
	wireSender   = netip.MustParseAddr("198.18.0.1")
	wireReceiver = netip.MustParseAddr("198.18.0.2")
	aliasNet     = netip.MustParsePrefix("198.19.0.0/16")
	visitorNet   = netip.MustParsePrefix("198.18.128.0/17")
)

const maxAliases = 30000

// aliases gives every destination an IPv4 address in one network.
type aliases struct {
	mu  sync.Mutex
	net netip.Prefix
	to  map[ident.Hash]*alias
	of  map[netip.Addr]*alias
}

type alias struct {
	h    ident.Hash
	a    netip.Addr
	used int64
}

func newAliases(p netip.Prefix) *aliases {
	return &aliases{net: p, to: map[ident.Hash]*alias{}, of: map[netip.Addr]*alias{}}
}

// give returns the alias of a destination. It starts from the hash, so it is
// usually the same after a restart. An address that may still be in use never goes
// to somebody else: there is none when all are taken.
func (t *aliases) give(h ident.Hash) (netip.Addr, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now().Unix()
	if x := t.to[h]; x != nil {
		x.used = now
		return x.a, true
	}
	if len(t.to) >= maxAliases && !t.tidy(now) {
		return netip.Addr{}, false
	}
	base, last := binary.BigEndian.Uint32(t.net.Addr().AsSlice()), uint32(1)<<(32-t.net.Bits())-1
	for i := uint32(binary.BigEndian.Uint16(h[30:])); ; i++ {
		if i&last == 0 || i&last == last {
			continue
		}
		a := netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, base|i&last)))
		if t.of[a] == nil {
			x := &alias{h, a, now}
			t.to[h], t.of[a] = x, x
			return a, true
		}
	}
}

// tidy looks at a few aliases, and forgets those without traffic for so long that
// no connection can be left.
func (t *aliases) tidy(now int64) (found bool) {
	n := 0
	for h, x := range t.to {
		if now-x.used > lifetime(protoTCP) {
			delete(t.to, h)
			delete(t.of, x.a)
			found = true
		}
		if n++; n >= 100 {
			break
		}
	}
	return
}

func (t *aliases) hash(a netip.Addr) (ident.Hash, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if x := t.of[a]; x != nil {
		x.used = time.Now().Unix()
		return x.h, true
	}
	return ident.Hash{}, false
}

// alias4 is the IPv4 address under which programs here reach a destination.
func (n *Net) alias4(h ident.Hash) (netip.Addr, bool) {
	if h == n.o.Svc.Keys.Hash {
		return svc4, true
	}
	return n.dests.give(h)
}

// send4 replaces the local addresses and sends the packet to destination h.
func send4(ep *session.Endpoint, h ident.Hash, b []byte) {
	rewrite4(b, 12, wireSender)
	rewrite4(b, 16, wireReceiver)
	ep.Send(h, session.KindIP, b)
}

// receive4 checks the constants and puts our own addresses in.
func (n *Net) receive4(t *aliases, from ident.Hash, i *info, b []byte, to netip.Addr) bool {
	if i.src != wireSender || i.dst != wireReceiver {
		return false
	}
	a, ok := t.give(from)
	if !ok {
		return false
	}
	i.src, i.dst = a, to
	rewrite4(b, 12, i.src)
	rewrite4(b, 16, i.dst)
	return true
}
