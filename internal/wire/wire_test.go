package wire

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
)

func sample() (*ident.Keys, *RouterInfo, *LeaseSet, *NameRecord) {
	r, d := ident.NewRouter(), ident.NewDest()
	now := time.Now().Truncate(time.Second)
	i := &RouterInfo{SigPub: r.Sig.Public(), KEMPub: r.KEM.Public(), Published: now, Caps: CapRelay, Addrs: []netip.AddrPort{netip.MustParseAddrPort("93.184.216.34:4567")}, Version: "1.0"}
	i.Sign(r)
	l := &LeaseSet{SigPub: d.Sig.Public(), KEMPub: d.KEM.Public(), Published: now, Leases: []Lease{{Gateway: r.Hash, Addr: i.Addrs[0], Tunnel: 7, Expires: now.Add(5 * time.Minute)}}}
	l.Sign(d)
	nonce, _ := cryptox.Hashcash(context.Background(), NameSubject("marty-de-big", d.Hash), NameDifficulty("marty-de-big"))
	n := &NameRecord{Name: "marty-de-big", SigPub: d.Sig.Public(), KEMPub: d.KEM.Public(), Registered: now, Renewed: now, Nonce: nonce}
	n.Sign(d)
	return d, i, l, n
}

// Every single flipped bit must make a record invalid.
func TestRecordsAreTamperProof(t *testing.T) {
	d, i, l, n := sample()
	now := time.Now()
	for name, c := range map[string]struct {
		raw []byte
		dec func([]byte) error
	}{
		"router": {i.Encode(), func(b []byte) error { _, err := DecodeRouterInfo(b); return err }},
		"lease":  {l.Encode(), func(b []byte) error { _, err := DecodeLeaseSet(b, now); return err }},
		"name":   {n.Encode(), func(b []byte) error { _, err := DecodeNameRecord(b, now); return err }},
	} {
		if err := c.dec(c.raw); err != nil {
			t.Fatal(name, err)
		}
		for p := 0; p < len(c.raw); p += 37 {
			b := append([]byte(nil), c.raw...)
			b[p] ^= 1 << (p % 8)
			if c.dec(b) == nil {
				t.Fatalf("%s: changed byte %d accepted", name, p)
			}
		}
		if c.dec(append(append([]byte(nil), c.raw...), 0)) == nil || c.dec(c.raw[:len(c.raw)-1]) == nil {
			t.Fatal(name, "wrong length accepted")
		}
	}
	x, _ := DecodeLeaseSet(l.Encode(), now)
	if x.Hash() != d.Hash {
		t.Fatal("hash does not match the keys")
	}
	if _, err := DecodeLeaseSet(l.Encode(), now.Add(6*time.Minute)); err == nil {
		t.Fatal("expired lease set accepted")
	}
}

func FuzzDecoders(f *testing.F) {
	_, i, l, n := sample()
	f.Add(i.Encode())
	f.Add(l.Encode())
	f.Add(n.Encode())
	f.Add(EncodeLeases(l.Leases))
	f.Fuzz(func(t *testing.T, b []byte) {
		DecodeRouterInfo(b)
		DecodeLeaseSet(b, time.Now())
		DecodeNameRecord(b, time.Now())
		DecodeLeases(b)
	})
}

// A later version adds fields: format 2 has them at the end. We must accept the
// record, keep the bytes for others, and still notice every change. A format we
// do not know gives ErrNewer, which nobody is punished for.
func TestNewerVersions(t *testing.T) {
	k := ident.NewRouter()
	i := &RouterInfo{SigPub: k.Sig.Public(), KEMPub: k.KEM.Public(), Published: time.Now(), Caps: CapRelay | 1<<15, Version: "7.0.0"}
	body := i.body()
	body[0] = 2
	w := &Writer{B: body}
	w.U32(5).Raw([]byte("later"))
	raw := append(append([]byte(nil), w.B...), k.Sig.Sign(ctxRouter, w.B)...)
	d, err := DecodeRouterInfo(raw)
	if err != nil || !d.Has(CapRelay) || d.Version != "7.0.0" || !bytes.Equal(d.Encode(), raw) {
		t.Fatal(d, err)
	}
	for p := 0; p < len(raw); p += 29 {
		b := append([]byte(nil), raw...)
		b[p] ^= 4
		if _, err := DecodeRouterInfo(b); err == nil {
			t.Fatal("changed byte accepted", p)
		}
	}
	raw[0] = 3
	for _, err := range []error{func() error { _, err := DecodeRouterInfo(raw); return err }(), func() error { _, err := DecodeLeaseSet(raw, time.Now()); return err }(), func() error { _, err := DecodeNameRecord(raw, time.Now()); return err }()} {
		if !errors.Is(err, ErrNewer) {
			t.Error(err)
		}
	}
	if v4, v6 := (&RouterInfo{Caps: CapRelay}).Talks(); !v4 || !v6 {
		t.Error("version 0.1 does not say what it can: that must not exclude it")
	}
}
