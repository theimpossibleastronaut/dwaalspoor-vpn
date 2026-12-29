package cryptox

import (
	"runtime"
	"sync"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

// xorStream applies the ChaCha20 stream of a key that is used once, with nonce 0.
//
// On amd64 the chacha20 package has no assembly, but chacha20poly1305 has. It
// makes the same stream, from the second block on: the first one is for its tag.
// So we take the first block from one package and the rest from the other, and
// throw the tag away. Half of the work of a relay was here, and now it is more than
// twice as fast. The outcome is bit for bit the same, see TestStream.
func xorStream(key, data []byte) {
	const block = 64
	var nonce [chacha20.NonceSize]byte
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce[:])
	if err != nil {
		panic(err)
	}
	if runtime.GOARCH != "amd64" || len(data) < 4*block {
		c.XORKeyStream(data, data)
		return
	}
	c.XORKeyStream(data[:block], data[:block])
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	bp := streams.Get().(*[]byte)
	out := a.Seal((*bp)[:0], nonce[:], data[block:], nil)
	copy(data[block:], out)
	*bp = out
	streams.Put(bp)
}

var streams = sync.Pool{New: func() any { b := make([]byte, 0, 1500); return &b }}
