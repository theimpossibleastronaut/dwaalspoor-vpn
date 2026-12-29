// Package ident defines the two identities a node has, and keeps them apart:
//
//	Router       public, tied to an IP address, carries reputation.
//	Destination  anonymous, the hash behind a .dwaalspoor name.
//
// Nothing in the protocol ever links a Router to a Destination. If it did,
// a name would lead straight to an IP address.
package ident

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"net/netip"
	"strings"

	"dwaalspoor-vpn/internal/cryptox"
)

type Hash [32]byte

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

const (
	HashChars = 52
	TLD       = "dwaalspoor"
	AltSuffix = "net.dwaalspoor" // alias: name.net.dwaalspoor == name.dwaalspoor
)

func (h Hash) String() string { return b32.EncodeToString(h[:]) }
func (h Hash) Short() string  { return h.String()[:10] }
func (h Hash) IsZero() bool   { return h == Hash{} }

func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }
func (h *Hash) UnmarshalText(b []byte) error {
	v, err := ParseHash(string(b))
	if err == nil {
		*h = v
	}
	return err
}

func ParseHash(s string) (Hash, error) {
	var h Hash
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), "."+TLD)
	if len(s) != HashChars {
		return h, errors.New("not a dwaalspoor hash")
	}
	b, err := b32.DecodeString(s)
	if err != nil || len(b) != 32 {
		return h, errors.New("not a dwaalspoor hash")
	}
	copy(h[:], b)
	if h.String() != s { // reject non-canonical encodings of the same hash
		return Hash{}, errors.New("not a canonical dwaalspoor hash")
	}
	return h, nil
}

// Prefix is the private (ULA) IPv6 range of the overlay: fd5a::/16.
// The remaining 112 bits come from the destination hash, so an address proves
// itself: whoever answers must own keys that hash to it.
var Prefix = netip.MustParsePrefix("fd5a::/16")

func Addr(h Hash) netip.Addr {
	var a [16]byte
	a[0], a[1] = 0xfd, 0x5a
	copy(a[2:], h[:14])
	return netip.AddrFrom16(a)
}

func IsOverlayAddr(a netip.Addr) bool { return Prefix.Contains(a) }

const (
	routerLabel = "dwaalspoor/v1 router-id"
	destLabel   = "dwaalspoor/v1 destination-id"
)

func hashKeys(label string, sig, kem []byte) Hash {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(sig)
	h.Write(kem)
	var out Hash
	h.Sum(out[:0])
	return out
}

func RouterHash(sig, kem []byte) Hash { return hashKeys(routerLabel, sig, kem) }
func DestHash(sig, kem []byte) Hash   { return hashKeys(destLabel, sig, kem) }

// Keys is the private half of an identity.
type Keys struct {
	Sig  *cryptox.SigPrivate
	KEM  *cryptox.KEMPrivate
	Hash Hash
}

const SeedSize = cryptox.SigSeedSize + cryptox.KEMSeedSize

func generate(f func(sig, kem []byte) Hash) *Keys {
	k := &Keys{Sig: cryptox.GenerateSig(), KEM: cryptox.GenerateKEM()}
	k.Hash = f(k.Sig.Public(), k.KEM.Public())
	return k
}

func fromSeed(seed []byte, f func(sig, kem []byte) Hash) (*Keys, error) {
	if len(seed) != SeedSize {
		return nil, cryptox.ErrKey
	}
	s, err := cryptox.SigFromSeed(seed[:cryptox.SigSeedSize])
	if err != nil {
		return nil, err
	}
	m, err := cryptox.KEMFromSeed(seed[cryptox.SigSeedSize:])
	if err != nil {
		return nil, err
	}
	return &Keys{Sig: s, KEM: m, Hash: f(s.Public(), m.Public())}, nil
}

func NewRouter() *Keys                       { return generate(RouterHash) }
func NewDest() *Keys                         { return generate(DestHash) }
func RouterFromSeed(b []byte) (*Keys, error) { return fromSeed(b, RouterHash) }
func DestFromSeed(b []byte) (*Keys, error)   { return fromSeed(b, DestHash) }

func (k *Keys) Seed() []byte     { return append(append([]byte{}, k.Sig.Seed()...), k.KEM.Seed()...) }
func (k *Keys) Addr() netip.Addr { return Addr(k.Hash) }

// CleanName validates and normalises a chosen host name. It returns the bare
// label, or an error. Accepts "name", "name.dwaalspoor" and "name.net.dwaalspoor".
func CleanName(s string) (string, error) {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
	if v, ok := strings.CutSuffix(s, "."+AltSuffix); ok {
		s = v
	} else {
		s = strings.TrimSuffix(s, "."+TLD)
	}
	// sub.name.dwaalspoor resolves to the owner of name.dwaalspoor (virtual hosts).
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) < 3 || len(s) > 40 {
		return "", errors.New("a name needs 3 to 40 characters")
	}
	if strings.HasPrefix(s, "xn--") { // a browser shows this as other letters, that can look like a name you know
		return "", errors.New("names with letters outside a-z are not allowed")
	}
	if s == "net" || s == "localhost" || s == "local" {
		return "", errors.New("this name is reserved")
	}
	for i, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' && i > 0 && i < len(s)-1
		if !ok {
			return "", errors.New("only a-z, 0-9 and inner dashes are allowed")
		}
	}
	return s, nil
}
