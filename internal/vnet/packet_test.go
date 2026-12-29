package vnet

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

func sum(b []byte, s uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

func udp4(src, dst string, sp, dp uint16, data []byte) []byte {
	b := make([]byte, 28+len(data))
	b[0], b[8], b[9] = 0x45, 64, protoUDP
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[20:], sp)
	binary.BigEndian.PutUint16(b[22:], dp)
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(data)))
	copy(b[28:], data)
	fix(b)
	return b
}
func fix(b []byte) {
	binary.BigEndian.PutUint16(b[10:], 0)
	binary.BigEndian.PutUint16(b[10:], sum(b[:20], 0))
	binary.BigEndian.PutUint16(b[26:], 0)
	ps := uint32(protoUDP) + uint32(len(b)-20)
	for i := 12; i < 20; i += 2 {
		ps += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	c := sum(b[20:], ps)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(b[26:], c)
}

func TestRewriteChecksum(t *testing.T) {
	for range 300000 {
		d := make([]byte, rand.IntN(40))
		for i := range d {
			d[i] = byte(rand.Uint32())
		}
		b := udp4("198.18.77.1", "9.9.9.9", uint16(rand.Uint32()), 53, d)
		n := netip.AddrFrom4([4]byte{100, 64, byte(rand.Uint32()), byte(rand.Uint32())})
		rewrite4(b, 12, n)
		got := append([]byte(nil), b...)
		fix(b)
		ip := binary.BigEndian.Uint16(got[10:])
		if ip%0xffff != binary.BigEndian.Uint16(b[10:])%0xffff || binary.BigEndian.Uint16(got[26:]) != binary.BigEndian.Uint16(b[26:]) {
			t.Fatalf("wrong checksum after rewrite: ip %x want %x, udp %x want %x", got[10:12], b[10:12], got[26:28], b[26:28])
		}
	}
}

func TestFirewall(t *testing.T) {
	c := conntrack{m: map[flow]*state{}}
	out := udp4("198.18.77.1", "9.9.9.9", 1000, 53, nil)
	in := udp4("9.9.9.9", "198.18.77.1", 53, 1000, nil)
	other := udp4("9.9.9.9", "198.18.77.1", 53, 1001, nil)
	i, _ := parse(in)
	if _, ok := c.incoming(&i, in); ok {
		t.Fatal("unsolicited packet accepted")
	}
	o, _ := parse(out)
	c.outgoing(&o, fromTUN)
	if w, ok := c.incoming(&i, in); !ok || w != fromTUN {
		t.Fatal("answer refused")
	}
	x, _ := parse(other)
	if _, ok := c.incoming(&x, other); ok {
		t.Fatal("answer to another port accepted")
	}
}

// A connection that is over, or an error message, does not keep the door open.
func TestFirewallCloses(t *testing.T) {
	c := conntrack{m: map[flow]*state{}}
	me, he := netip.MustParseAddr("fd5a::1"), netip.MustParseAddr("fd5a::2")
	out := info{src: me, dst: he, proto: protoTCP, sport: 1000, dport: 80, flags: 2}
	in := info{src: he, dst: me, proto: protoTCP, sport: 80, dport: 1000, flags: 16}
	later := func(d int64) {
		for _, s := range c.m {
			s.last -= d
		}
	}
	c.outgoing(&out, fromTUN)
	later(3600)
	if _, ok := c.incoming(&in, nil); !ok {
		t.Fatal("a quiet connection is closed")
	}
	fin := in
	fin.flags = 17
	c.incoming(&fin, nil)
	later(3600)
	if _, ok := c.incoming(&in, nil); !ok {
		t.Fatal("half closed is not closed")
	}
	end := out
	end.flags = 17
	c.outgoing(&end, fromTUN)
	if _, ok := c.incoming(&in, nil); !ok {
		t.Fatal("no time for the last packets")
	}
	later(100)
	if _, ok := c.incoming(&in, nil); ok {
		t.Fatal("a closed connection still lets packets in")
	}
	if !c.outgoing(&out, fromLocal) {
		t.Fatal("the port cannot be used again")
	}
	if o, ok := c.incoming(&in, nil); !ok || o != fromLocal {
		t.Fatal("the new connection does not work")
	}

	quoted := make([]byte, 48+48) // IPv6 and ICMP headers, and the start of our own packet
	b := quoted[48:]
	b[0], b[6] = 6<<4, protoTCP
	copy(b[8:], me.AsSlice())
	copy(b[24:], he.AsSlice())
	binary.BigEndian.PutUint16(b[40:], 1000)
	binary.BigEndian.PutUint16(b[42:], 80)
	e := info{src: he, dst: me, proto: protoICMP6, icmp: 1, hl: 40}
	later(1000)
	if _, ok := c.incoming(&e, quoted); !ok {
		t.Fatal("an honest error is refused")
	}
	for _, s := range c.m {
		if time.Now().Unix()-s.last < 900 {
			t.Fatal("an error keeps the connection alive")
		}
	}
	e.src = netip.MustParseAddr("fd5a::3")
	if _, ok := c.incoming(&e, quoted); ok {
		t.Fatal("an error from somebody else")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(udp4("1.2.3.4", "5.6.7.8", 1, 2, []byte("x")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if i, ok := parse(b); ok && len(b) >= i.hl+8 {
			(&conntrack{m: map[flow]*state{}}).incoming(&i, b)
			parseQuoted(b)
		}
	})
}
