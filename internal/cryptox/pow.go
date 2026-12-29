package cryptox

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

func leadingZeros(b []byte) int {
	n := 0
	for _, v := range b {
		if v == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(v)
	}
	return n
}

// identityWork is memory-hard (8 MiB), which removes most of the advantage of
// GPUs and ASICs. It makes creating thousands of fake routers expensive while
// verification stays at a few milliseconds, once per identity.
func identityWork(id []byte, nonce uint64) int {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], nonce)
	return leadingZeros(argon2.IDKey(append(append([]byte{}, id...), n[:]...), []byte("dwaalspoor/v1 identity-pow"), 1, 8*1024, 1, 16))
}

// MintIdentity searches a nonce with the wanted difficulty on all CPU cores.
func MintIdentity(ctx context.Context, id []byte, difficulty int) (uint64, error) {
	if difficulty <= 0 {
		return 0, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var next atomic.Uint64
	found := make(chan uint64, 1)
	var wg sync.WaitGroup
	for range max(1, runtime.NumCPU()) {
		wg.Go(func() {
			for ctx.Err() == nil {
				n := next.Add(1)
				if identityWork(id, n) >= difficulty {
					select {
					case found <- n:
					default:
					}
					cancel()
					return
				}
			}
		})
	}
	wg.Wait()
	select {
	case n := <-found:
		return n, nil
	default:
		return 0, ctx.Err()
	}
}

func CheckIdentity(id []byte, nonce uint64, difficulty int) bool {
	return difficulty <= 0 || identityWork(id, nonce) >= difficulty
}

// Hashcash is a cheap puzzle in front of expensive handshakes. The receiver
// checks it with one SHA-256 before touching any public-key operation.
func Hashcash(ctx context.Context, subject []byte, difficulty int) (uint64, error) {
	h := sha256.Sum256(subject)
	var buf [40]byte
	copy(buf[:], h[:])
	for n := uint64(0); ; n++ {
		if n&0xffff == 0 && ctx.Err() != nil {
			return 0, ctx.Err()
		}
		binary.BigEndian.PutUint64(buf[32:], n)
		s := sha256.Sum256(buf[:])
		if leadingZeros(s[:]) >= difficulty {
			return n, nil
		}
	}
}

func CheckHashcash(subject []byte, nonce uint64, difficulty int) bool {
	return Work(subject, nonce) >= difficulty
}

// Work tells how much was done for a puzzle, in bits. Who is busy can then help
// the ones first that did the most.
func Work(subject []byte, nonce uint64) int {
	h := sha256.Sum256(subject)
	var buf [40]byte
	copy(buf[:], h[:])
	binary.BigEndian.PutUint64(buf[32:], nonce)
	s := sha256.Sum256(buf[:])
	return leadingZeros(s[:])
}
