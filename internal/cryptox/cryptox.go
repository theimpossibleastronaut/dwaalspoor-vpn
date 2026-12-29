// Package cryptox holds every cryptographic building block of dwaalspoor-vpn.
//
// Rules of this package:
//   - No home-made primitives. Everything comes from the Go standard library
//     (crypto/mlkem, crypto/mldsa, crypto/ecdh, crypto/ed25519) or x/crypto.
//   - Everything asymmetric is hybrid: a classic and a post-quantum algorithm
//     are combined so that BOTH have to be broken.
//   - Every key derivation and signature carries a context label, so a value
//     made for one purpose can never be replayed for another.
package cryptox

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KEMPublicSize = 32 + mlkem.EncapsulationKeySize1024 // X25519 + ML-KEM-1024
	KEMCipherSize = 32 + mlkem.CiphertextSize1024
	KEMSeedSize   = 32 + mlkem.SeedSize

	SigPublicSize = ed25519.PublicKeySize + 1952 // Ed25519 + ML-DSA-65
	SigSize       = ed25519.SignatureSize + 3309
	SigSeedSize   = ed25519.SeedSize + mldsa.PrivateKeySize

	KeySize = 32
	TagSize = chacha20poly1305.Overhead
)

var (
	ErrDecrypt   = errors.New("cryptox: authentication failed")
	ErrSignature = errors.New("cryptox: invalid signature")
	ErrKey       = errors.New("cryptox: malformed key")
)

// Random returns n bytes from the operating system CSPRNG.
func Random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails since Go 1.24, it aborts the program instead
	return b
}

// RandomUint64 returns a cryptographically random integer.
func RandomUint64() uint64 { return binary.BigEndian.Uint64(Random(8)) }

// RandomIntn returns an unbiased random integer in [0, n).
func RandomIntn(n int) int {
	if n <= 1 {
		return 0
	}
	limit := ^uint64(0) - ^uint64(0)%uint64(n)
	for {
		if v := RandomUint64(); v < limit {
			return int(v % uint64(n))
		}
	}
}

// Derive expands secret into n bytes bound to label and context.
func Derive(secret []byte, label string, context []byte, n int) []byte {
	out, err := hkdf.Key(sha512.New, secret, context, "dwaalspoor/v1 "+label, n)
	if err != nil {
		panic(err) // only possible with an absurd n: a programming error
	}
	return out
}

// Equal compares in constant time.
func Equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// ---------------------------------------------------------------------------
// Hybrid KEM: X25519 + ML-KEM-1024
// ---------------------------------------------------------------------------

type KEMPrivate struct {
	x    *ecdh.PrivateKey
	m    *mlkem.DecapsulationKey1024
	seed []byte
	pub  []byte
}

func GenerateKEM() *KEMPrivate {
	k, err := KEMFromSeed(Random(KEMSeedSize))
	if err != nil {
		panic(err)
	}
	return k
}

func KEMFromSeed(seed []byte) (*KEMPrivate, error) {
	if len(seed) != KEMSeedSize {
		return nil, ErrKey
	}
	x, err := ecdh.X25519().NewPrivateKey(seed[:32])
	if err != nil {
		return nil, err
	}
	m, err := mlkem.NewDecapsulationKey1024(seed[32:])
	if err != nil {
		return nil, err
	}
	pub := append(append([]byte{}, x.PublicKey().Bytes()...), m.EncapsulationKey().Bytes()...)
	return &KEMPrivate{x: x, m: m, seed: append([]byte{}, seed...), pub: pub}, nil
}

func (k *KEMPrivate) Seed() []byte   { return k.seed }
func (k *KEMPrivate) Public() []byte { return k.pub }

// combine binds both shared secrets to the full transcript of the exchange.
func combine(ssM, ssX, ct, pub []byte) []byte {
	h := sha3.New512()
	h.Write([]byte("dwaalspoor/v1 hybrid-kem x25519+mlkem1024"))
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ct)
	h.Write(pub)
	return h.Sum(nil)[:KeySize]
}

// Encapsulate creates a fresh shared secret for the owner of pub.
func Encapsulate(pub []byte) (ct, secret []byte, err error) {
	if len(pub) != KEMPublicSize {
		return nil, nil, ErrKey
	}
	px, err := ecdh.X25519().NewPublicKey(pub[:32])
	if err != nil {
		return nil, nil, err
	}
	pm, err := mlkem.NewEncapsulationKey1024(pub[32:])
	if err != nil {
		return nil, nil, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ssX, err := eph.ECDH(px) // rejects low-order points
	if err != nil {
		return nil, nil, err
	}
	ssM, ctM := pm.Encapsulate()
	ct = append(append(make([]byte, 0, KEMCipherSize), eph.PublicKey().Bytes()...), ctM...)
	return ct, combine(ssM, ssX, ct, pub), nil
}

// Decapsulate recovers the shared secret from ct.
func (k *KEMPrivate) Decapsulate(ct []byte) ([]byte, error) {
	if len(ct) != KEMCipherSize {
		return nil, ErrKey
	}
	px, err := ecdh.X25519().NewPublicKey(ct[:32])
	if err != nil {
		return nil, err
	}
	ssX, err := k.x.ECDH(px)
	if err != nil {
		return nil, err
	}
	ssM, err := k.m.Decapsulate(ct[32:])
	if err != nil {
		return nil, err
	}
	return combine(ssM, ssX, ct, k.pub), nil
}

// ---------------------------------------------------------------------------
// Hybrid signatures: Ed25519 + ML-DSA-65
// ---------------------------------------------------------------------------

type SigPrivate struct {
	e    ed25519.PrivateKey
	m    *mldsa.PrivateKey
	seed []byte
	pub  []byte
}

func GenerateSig() *SigPrivate {
	k, err := SigFromSeed(Random(SigSeedSize))
	if err != nil {
		panic(err)
	}
	return k
}

func SigFromSeed(seed []byte) (*SigPrivate, error) {
	if len(seed) != SigSeedSize {
		return nil, ErrKey
	}
	e := ed25519.NewKeyFromSeed(seed[:32])
	m, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[32:])
	if err != nil {
		return nil, err
	}
	pub := append(append([]byte{}, e.Public().(ed25519.PublicKey)...), m.PublicKey().Bytes()...)
	return &SigPrivate{e: e, m: m, seed: append([]byte{}, seed...), pub: pub}, nil
}

func (k *SigPrivate) Seed() []byte   { return k.seed }
func (k *SigPrivate) Public() []byte { return k.pub }

func digest(context string, msg []byte) []byte {
	h := sha3.New512()
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(context)))
	h.Write(l[:])
	h.Write([]byte(context))
	h.Write(msg)
	return h.Sum(nil)
}

// Sign makes both signatures over msg within the given context.
func (k *SigPrivate) Sign(context string, msg []byte) []byte {
	d := digest(context, msg)
	sig := ed25519.Sign(k.e, d)
	m, err := k.m.Sign(nil, d, &mldsa.Options{Context: context})
	if err != nil {
		panic(err)
	}
	return append(sig, m...)
}

// Verify succeeds only if BOTH signatures are valid.
func Verify(pub []byte, context string, msg, sig []byte) error {
	if len(pub) != SigPublicSize || len(sig) != SigSize {
		return ErrSignature
	}
	d := digest(context, msg)
	if !ed25519.Verify(ed25519.PublicKey(pub[:32]), d, sig[:64]) {
		return ErrSignature
	}
	pm, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub[32:])
	if err != nil {
		return ErrSignature
	}
	if mldsa.Verify(pm, d, sig[64:], &mldsa.Options{Context: context}) != nil {
		return ErrSignature
	}
	return nil
}

// ---------------------------------------------------------------------------
// Symmetric encryption: ChaCha20-Poly1305 with 256-bit keys
// ---------------------------------------------------------------------------

func NewAEAD(key []byte) cipher.AEAD {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return a
}

// CounterNonce turns a never-repeating counter into a nonce.
func CounterNonce(n uint64) (out [chacha20poly1305.NonceSize]byte) {
	binary.BigEndian.PutUint64(out[4:], n)
	return
}

// SealTo encrypts msg to a KEM public key: kemCiphertext || aead(msg).
func SealTo(pub []byte, label string, msg []byte) ([]byte, error) {
	ct, ss, err := Encapsulate(pub)
	if err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSize]byte // the key is used exactly once
	return NewAEAD(Derive(ss, label, nil, KeySize)).Seal(ct, nonce[:], msg, nil), nil
}

// OpenFrom reverses SealTo.
func (k *KEMPrivate) OpenFrom(label string, box []byte) ([]byte, error) {
	if len(box) < KEMCipherSize+TagSize {
		return nil, io.ErrUnexpectedEOF
	}
	ss, err := k.Decapsulate(box[:KEMCipherSize])
	if err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	out, err := NewAEAD(Derive(ss, label, nil, KeySize)).Open(nil, nonce[:], box[KEMCipherSize:], nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}

// SealWithKey encrypts with a random 192-bit nonce (safe for long-lived keys).
func SealWithKey(key, msg, ad []byte) []byte {
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		panic(err)
	}
	nonce := Random(a.NonceSize())
	return a.Seal(nonce, nonce, msg, ad)
}

func OpenWithKey(key, box, ad []byte) ([]byte, error) {
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(box) < a.NonceSize()+a.Overhead() {
		return nil, ErrDecrypt
	}
	out, err := a.Open(nil, box[:a.NonceSize()], box[a.NonceSize():], ad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return out, nil
}
