package cryptox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/chacha20"
)

func TestKEM(t *testing.T) {
	k := GenerateKEM()
	ct, a, err := Encapsulate(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.Decapsulate(ct)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("secrets differ", err)
	}
	for _, i := range []int{0, 40, len(ct) - 1} { // tamper with either half
		c := bytes.Clone(ct)
		c[i] ^= 1
		if x, err := k.Decapsulate(c); err == nil && bytes.Equal(x, a) {
			t.Fatal("tampered ciphertext accepted at", i)
		}
	}
}

func TestSignatureNeedsBothHalves(t *testing.T) {
	k := GenerateSig()
	msg := []byte("hoi")
	sig := k.Sign("ctx", msg)
	if Verify(k.Public(), "ctx", msg, sig) != nil {
		t.Fatal("valid signature rejected")
	}
	for _, i := range []int{0, 70, len(sig) - 1} {
		s := bytes.Clone(sig)
		s[i] ^= 1
		if Verify(k.Public(), "ctx", msg, s) == nil {
			t.Fatal("broken half accepted at", i)
		}
	}
	if Verify(k.Public(), "other", msg, sig) == nil {
		t.Fatal("signature valid in another context")
	}
}

func TestSeedRoundTrip(t *testing.T) {
	k := GenerateKEM()
	k2, _ := KEMFromSeed(k.Seed())
	s := GenerateSig()
	s2, _ := SigFromSeed(s.Seed())
	if !bytes.Equal(k.Public(), k2.Public()) || !bytes.Equal(s.Public(), s2.Public()) {
		t.Fatal("seed does not reproduce the key")
	}
}

func TestLionessTagging(t *testing.T) {
	k := NewLayerKey(Random(32), "t")
	p := Random(1377)
	c := bytes.Clone(p)
	k.Encrypt(c)
	d := bytes.Clone(c)
	k.Decrypt(d)
	if !bytes.Equal(p, d) {
		t.Fatal("round trip failed")
	}
	// One flipped bit must destroy the whole block, in both directions.
	for _, f := range []func([]byte){k.Encrypt, k.Decrypt} {
		a, b := bytes.Clone(p), bytes.Clone(p)
		b[1300] ^= 1
		f(a)
		f(b)
		same := 0
		for i := range a {
			if a[i] == b[i] {
				same++
			}
		}
		if same > 40 { // expected 1377/256 = 5
			t.Fatal("cell is malleable, equal bytes:", same)
		}
	}
}

func TestSealTo(t *testing.T) {
	k := GenerateKEM()
	box, _ := SealTo(k.Public(), "x", []byte("geheim"))
	if m, err := k.OpenFrom("x", box); err != nil || string(m) != "geheim" {
		t.Fatal(err)
	}
	if _, err := k.OpenFrom("y", box); err == nil {
		t.Fatal("label not bound")
	}
}

func TestPow(t *testing.T) {
	id := Random(32)
	n, err := MintIdentity(context.Background(), id, 3)
	if err != nil || !CheckIdentity(id, n, 3) {
		t.Fatal("identity pow", err)
	}
	n, _ = Hashcash(context.Background(), id, 12)
	if !CheckHashcash(id, n, 12) || CheckHashcash(Random(32), n, 40) {
		t.Fatal("hashcash")
	}
}

func BenchmarkLioness(b *testing.B) {
	k := NewLayerKey(Random(32), "t")
	c := Random(1377)
	b.SetBytes(1377)
	b.ReportAllocs()
	for b.Loop() {
		k.Encrypt(c)
	}
}
func BenchmarkIdentityCheck(b *testing.B) {
	id := Random(32)
	for b.Loop() {
		CheckIdentity(id, 1, 8)
	}
}
func BenchmarkVerify(b *testing.B) {
	k := GenerateSig()
	s := k.Sign("c", []byte("m"))
	for b.Loop() {
		Verify(k.Public(), "c", []byte("m"), s)
	}
}
func BenchmarkKEM(b *testing.B) {
	k := GenerateKEM()
	for b.Loop() {
		ct, _, _ := Encapsulate(k.Public())
		k.Decapsulate(ct)
	}
}

// The fast stream must be the ordinary one: older nodes and other processors use that.
func TestStream(t *testing.T) {
	for n := range 3000 {
		key, a := Random(32), Random(n)
		b := append([]byte(nil), a...)
		c, _ := chacha20.NewUnauthenticatedCipher(key, make([]byte, 12))
		c.XORKeyStream(a, a)
		xorStream(key, b)
		if !bytes.Equal(a, b) {
			t.Fatal("another stream for length", n)
		}
	}
}

// Fixed values: these may never change, or versions cannot talk with each other.
func TestLionessVector(t *testing.T) {
	b := make([]byte, 1395)
	NewLayerKey([]byte("secret"), "cell").Encrypt(b)
	if h := sha256.Sum256(b); hex.EncodeToString(h[:8]) != "31066f6576e06677" {
		t.Fatal(hex.EncodeToString(h[:8]))
	}
}

func BenchmarkLayer(b *testing.B) {
	k, x := NewLayerKey(Random(32), "cell"), make([]byte, 1395)
	b.SetBytes(1395)
	for b.Loop() {
		k.Encrypt(x)
	}
}
