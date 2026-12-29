package cryptox

import (
	"hash"
	"sync"

	"golang.org/x/crypto/blake2b"
)

// LayerKey is one onion layer. It implements LIONESS, a wide-block cipher made
// of ChaCha20 and keyed BLAKE2b (Anderson & Biham, 1996; also used by Sphinx).
//
// Why a wide-block cipher and not ChaCha20-Poly1305 per hop?
//   - The length never changes, so a relay cannot see its position in a tunnel.
//   - Flipping one bit scrambles the WHOLE cell. A relay that "tags" a cell
//     hoping an accomplice recognises it later only produces random noise.
type LayerKey struct {
	k1, k3 [32]byte
	h2, h4 sync.Pool
}

const lionessLeft = 32

func NewLayerKey(secret []byte, label string) *LayerKey {
	m := Derive(secret, "lioness "+label, nil, 128)
	k := &LayerKey{}
	copy(k.k1[:], m[0:32])
	copy(k.k3[:], m[64:96])
	k2, k4 := m[32:64], m[96:128]
	mk := func(key []byte) func() any {
		return func() any {
			h, err := blake2b.New256(key)
			if err != nil {
				panic(err)
			}
			return h
		}
	}
	k.h2.New, k.h4.New = mk(k2), mk(k4)
	return k
}

func (k *LayerKey) stream(sub *[32]byte, l, r []byte) {
	var key [32]byte
	for i := range key {
		key[i] = sub[i] ^ l[i]
	}
	xorStream(key[:], r)
}

func (k *LayerKey) hash(p *sync.Pool, l, r []byte) {
	h := p.Get().(hash.Hash)
	h.Reset()
	h.Write(r)
	var sum [32]byte
	h.Sum(sum[:0])
	p.Put(h)
	for i := range sum {
		l[i] ^= sum[i]
	}
}

// Encrypt adds this layer in place. block must be longer than 32 bytes.
func (k *LayerKey) Encrypt(block []byte) {
	l, r := block[:lionessLeft], block[lionessLeft:]
	k.stream(&k.k1, l, r)
	k.hash(&k.h2, l, r)
	k.stream(&k.k3, l, r)
	k.hash(&k.h4, l, r)
}

// Decrypt removes this layer in place.
func (k *LayerKey) Decrypt(block []byte) {
	l, r := block[:lionessLeft], block[lionessLeft:]
	k.hash(&k.h4, l, r)
	k.stream(&k.k3, l, r)
	k.hash(&k.h2, l, r)
	k.stream(&k.k1, l, r)
}

// XORStream applies a one-time keystream; used for build replies.
func XORStream(key, data []byte) { xorStream(key, data) }
