package vnet

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"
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

func FuzzParse(f *testing.F) {
	f.Add(udp4("1.2.3.4", "5.6.7.8", 1, 2, []byte("x")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if i, ok := parse(b); ok && len(b) >= i.hl+8 {
			(&conntrack{m: map[flow]*state{}}).incoming(&i, b)
			parseQuoted(b)
		}
	})
}
