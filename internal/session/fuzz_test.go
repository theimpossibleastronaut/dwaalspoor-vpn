package session

import (
	"testing"

	"dwaalspoor-vpn/internal/tunnel"
)

func FuzzFragments(f *testing.F) {
	for _, n := range []int{1, 1303, 1304, 9000} {
		l, _ := Fragments(make([]byte, n))
		for _, b := range l {
			f.Add(b[:20])
		}
	}
	var a Assembler
	f.Fuzz(func(t *testing.T, h []byte) {
		b := make([]byte, tunnel.PacketSize)
		copy(b, h)
		if m := a.Add(b); len(m) > maxFrags*fragData || a.held > maxHeld || len(a.order) > 2*maxHeld {
			t.Error("too much")
		}
	})
}
