package wire

import (
	"testing"
	"time"

	"dwaalspoor-vpn/internal/ident"
)

// Whatever comes in, decoding must not crash.
func FuzzRecords(f *testing.F) {
	k, d := ident.NewRouter(), ident.NewDest()
	i := &RouterInfo{SigPub: k.Sig.Public(), KEMPub: k.KEM.Public(), Published: time.Now(), Version: "1.2.3"}
	i.Sign(k)
	l := &LeaseSet{SigPub: d.Sig.Public(), KEMPub: d.KEM.Public(), Published: time.Now(), Leases: []Lease{{Tunnel: 1, Expires: time.Now().Add(time.Minute)}}}
	l.Sign(d)
	f.Add(i.Encode())
	f.Add(l.Encode())
	f.Add(EncodeLeases(l.Leases))
	f.Add([]byte{2, 0, 0, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		now := time.Now()
		if r, err := DecodeRouterInfo(b); err == nil && string(r.Encode()) != string(b) {
			t.Error("router: not the same bytes")
		}
		if l, err := DecodeLeaseSet(b, now); err == nil && string(l.Encode()) != string(b) {
			t.Error("lease set: not the same bytes")
		}
		DecodeNameRecord(b, now)
		if l, err := DecodeLeases(b); err == nil && string(EncodeLeases(l)) != string(b) {
			t.Error("leases: not the same bytes")
		}
		r := &Reader{B: b}
		for r.Err == nil && len(r.B) > 0 {
			switch r.U8() % 7 {
			case 0:
				r.U16()
			case 1:
				r.U32()
			case 2:
				r.Str()
			case 3:
				r.Bytes(1000)
			case 4:
				r.Addr()
			case 5:
				r.Addr18()
			case 6:
				r.Hash()
			}
		}
	})
}
