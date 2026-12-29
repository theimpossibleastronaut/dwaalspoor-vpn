package ident

import "testing"

func TestNames(t *testing.T) {
	for in, want := range map[string]string{"Marty": "marty", "marty.dwaalspoor.": "marty", "marty.net.dwaalspoor": "marty", "blog.marty.dwaalspoor": "marty", "a.b.opa-big.net.dwaalspoor": "opa-big"} {
		if got, err := CleanName(in); err != nil || got != want {
			t.Error(in, got, err)
		}
	}
	for _, in := range []string{"", "ab", "-abc", "abc-", "net", "localhost", "a_b_c", "mártý", "marty\x1b[31m", "x y z", "net.dwaalspoor"} {
		if got, err := CleanName(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestHash(t *testing.T) {
	k := NewDest()
	h, err := ParseHash(k.Hash.String() + ".dwaalspoor")
	if err != nil || h != k.Hash {
		t.Fatal(err)
	}
	if k2, err := DestFromSeed(k.Seed()); err != nil || k2.Hash != k.Hash {
		t.Fatal("seed gives another hash")
	}
	if RouterHash(k.Sig.Public(), k.KEM.Public()) == k.Hash {
		t.Fatal("router and destination hashes must differ for the same keys")
	}
	if !IsOverlayAddr(k.Addr()) {
		t.Fatal("address outside the overlay")
	}
}
