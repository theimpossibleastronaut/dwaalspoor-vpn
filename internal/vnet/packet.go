// Package vnet connects IP traffic to the overlay: the network interface, a
// stateful firewall, exposed services, the exit, DNS and the SOCKS5 proxy.
package vnet

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

const (
	protoICMP4 = 1
	protoTCP   = 6
	protoUDP   = 17
	protoICMP6 = 58
)

// flow is a connection seen from our side.
type flow struct {
	proto         uint8
	local, remote netip.Addr
	lport, rport  uint16
}

type info struct {
	src, dst     netip.Addr
	proto        uint8
	sport, dport uint16
	hl           int  // offset of the transport header
	icmp         byte // type
	flags        byte // of TCP
}

// parse reads the headers of one IP packet. ok is false for anything odd, and
// odd packets are dropped.
func parse(b []byte) (i info, ok bool) {
	if len(b) < 20 {
		return
	}
	switch b[0] >> 4 {
	case 4:
		i.hl = int(b[0]&15) * 4
		if i.hl < 20 || len(b) < i.hl || int(binary.BigEndian.Uint16(b[2:])) != len(b) {
			return
		}
		i.src, i.dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		i.proto = b[9]
		if binary.BigEndian.Uint16(b[6:])&0x3fff != 0 { // fragments: not supported, MTU is known
			return
		}
	case 6:
		if len(b) < 40 || int(binary.BigEndian.Uint16(b[4:]))+40 != len(b) {
			return
		}
		i.src, i.dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		i.proto, i.hl = b[6], 40
		for i.proto == 0 || i.proto == 60 || i.proto == 43 { // skip option headers
			if len(b) < i.hl+8 {
				return
			}
			i.proto, i.hl = b[i.hl], i.hl+8+int(b[i.hl+1])*8
		}
	default:
		return
	}
	t := b[min(i.hl, len(b)):]
	switch i.proto {
	case protoTCP:
		if len(t) < 20 {
			return
		}
	case protoUDP, protoICMP4, protoICMP6:
		if len(t) < 8 {
			return
		}
	default:
		return
	}
	if i.proto == protoTCP || i.proto == protoUDP {
		i.sport, i.dport = binary.BigEndian.Uint16(t), binary.BigEndian.Uint16(t[2:])
		if i.proto == protoTCP {
			i.flags = t[13]
		}
	} else {
		i.icmp = t[0]
		id := binary.BigEndian.Uint16(t[4:])
		i.sport, i.dport = id, id
	}
	return i, true
}

func (i *info) isEchoRequest() bool {
	return i.proto == protoICMP4 && i.icmp == 8 || i.proto == protoICMP6 && i.icmp == 128
}
func (i *info) isEchoReply() bool {
	return i.proto == protoICMP4 && i.icmp == 0 || i.proto == protoICMP6 && i.icmp == 129
}
func (i *info) isICMPError() bool {
	return i.proto == protoICMP4 && (i.icmp == 3 || i.icmp == 11 || i.icmp == 12) || i.proto == protoICMP6 && i.icmp < 128
}

// origin says who started a flow, so that answers go back to the same place.
type origin uint8

const (
	fromTUN   origin = 1
	fromLocal origin = 2 // our own user-space stack: SOCKS5, DNS forwarding
)

type state struct {
	o    origin
	shut uint8 // who ended the TCP connection
	last int64
}

const (
	weEnded   = 1
	theyEnded = 2
)

// follow sees a TCP connection end, so that the door does not stay open for hours.
func (s *state) follow(i *info, side uint8) {
	switch {
	case i.proto != protoTCP:
	case i.flags&4 != 0: // RST
		s.shut = weEnded | theyEnded
	case i.flags&1 != 0: // FIN
		s.shut |= side
	case i.flags&2 != 0 && side == weEnded: // SYN: the same ports again
		s.shut = 0
	}
}

func (s *state) life(proto uint8) int64 {
	if s.shut == weEnded|theyEnded {
		return 60
	}
	return lifetime(proto)
}

// conntrack is the firewall. The rule is simple: traffic comes in only when it
// answers traffic that went out. Without it, every program on this computer
// that listens on all addresses would be open to all of dwaalspoor.
type conntrack struct {
	mu sync.Mutex
	m  map[flow]*state
}

const maxFlows = 65536

func lifetime(proto uint8) int64 {
	switch proto {
	case protoTCP:
		return int64(2 * time.Hour / time.Second)
	case protoUDP:
		return 180
	}
	return 30
}

func (c *conntrack) outgoing(i *info, o origin) bool {
	if (i.proto == protoICMP4 || i.proto == protoICMP6) && !i.isEchoRequest() {
		return i.isICMPError() || i.isEchoReply()
	}
	f := flow{i.proto, i.src, i.dst, i.sport, i.dport}
	now := time.Now().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.m[f]; s != nil {
		if s.o != o {
			if now-s.last < s.life(i.proto) {
				return false
			}
			s.o = o
		}
		s.last = now
		s.follow(i, weEnded)
		return true
	}
	if len(c.m) >= maxFlows {
		return false
	}
	c.m[f] = &state{o: o, last: now}
	return true
}

func (c *conntrack) incoming(i *info, pkt []byte) (origin, bool) {
	f := flow{i.proto, i.dst, i.src, i.dport, i.sport}
	if i.isICMPError() { // only when it is about something we sent ourselves
		in, ok := parseQuoted(pkt[i.hl+8:])
		if !ok || in.src != i.dst || !outside(in.dst) && in.dst != i.src { // in the overlay there are no routers in between
			return 0, false
		}
		f = flow{in.proto, in.src, in.dst, in.sport, in.dport}
	} else if (i.proto == protoICMP4 || i.proto == protoICMP6) && !i.isEchoReply() {
		return 0, false
	}
	now := time.Now().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.m[f]
	if s == nil || now-s.last > s.life(f.proto) {
		return 0, false
	}
	if !i.isICMPError() { // an error does not keep it open
		s.last = now
		s.follow(i, theyEnded)
	}
	return s.o, true
}

// parseQuoted reads the truncated packet inside an ICMP error.
func parseQuoted(b []byte) (i info, ok bool) {
	if len(b) >= 28 && b[0]>>4 == 4 {
		i.hl = int(b[0]&15) * 4
		i.src, i.dst, i.proto = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[9]
	} else if len(b) >= 48 && b[0]>>4 == 6 {
		i.hl = 40
		i.src, i.dst, i.proto = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40])), b[6]
	} else {
		return
	}
	if len(b) < i.hl+4 || i.hl < 20 {
		return
	}
	i.sport, i.dport = binary.BigEndian.Uint16(b[i.hl:]), binary.BigEndian.Uint16(b[i.hl+2:])
	return i, true
}

func (c *conntrack) sweep() {
	now := time.Now().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	for f, s := range c.m {
		if now-s.last > s.life(f.proto) {
			delete(c.m, f)
		}
	}
}

// rewrite4 changes an address in an IPv4 packet and repairs both checksums.
func rewrite4(b []byte, off int, a netip.Addr) {
	n := a.As4()
	hl := int(b[0]&15) * 4
	old := [4]byte(b[off : off+4])
	copy(b[off:], n[:])
	fix := func(p int) {
		sum := uint32(^binary.BigEndian.Uint16(b[p:]))
		for i := 0; i < 4; i += 2 {
			sum += uint32(^binary.BigEndian.Uint16(old[i:])) + uint32(binary.BigEndian.Uint16(n[i:]))
		}
		for sum > 0xffff {
			sum = sum>>16 + sum&0xffff
		}
		binary.BigEndian.PutUint16(b[p:], ^uint16(sum))
	}
	fix(10)
	switch b[9] {
	case protoTCP:
		if len(b) >= hl+18 {
			fix(hl + 16)
		}
	case protoUDP:
		if len(b) >= hl+8 && binary.BigEndian.Uint16(b[hl+6:]) != 0 {
			if fix(hl + 6); b[hl+6]|b[hl+7] == 0 { // zero means "no checksum" in UDP
				b[hl+6], b[hl+7] = 0xff, 0xff
			}
		}
	}
}
