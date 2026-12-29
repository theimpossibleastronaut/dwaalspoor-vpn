// Package limit has the flow control used against floods.
package limit

import (
	"sync"
	"time"
)

// Bucket is a token bucket. A nil or zero-rate Bucket allows everything.
type Bucket struct {
	mu     sync.Mutex
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

func NewBucket(rate, burst float64) *Bucket {
	return &Bucket{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (b *Bucket) SetRate(rate, burst float64) {
	b.mu.Lock()
	b.rate, b.burst = rate, burst
	b.tokens = min(b.tokens, burst)
	b.mu.Unlock()
}

func (b *Bucket) Allow(n float64) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rate <= 0 {
		return b.burst <= 0 // burst 0 and rate 0: unlimited; otherwise closed
	}
	now := time.Now()
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// Fair is a bucket for many users. As long as there is enough, everybody gets
// what he asks. When it gets scarce, whoever used more than an equal share of this
// second has to wait. So one user can never take the room of all others.
type Fair struct {
	Bucket
	fmu           sync.Mutex
	second        int64
	users, before int
}

// Share is what one user took. The zero value is ready.
type Share struct {
	second int64
	used   float64
}

func (f *Fair) Allow(s *Share, n float64) bool {
	now := time.Now().Unix()
	f.fmu.Lock()
	if now != f.second {
		f.second, f.before, f.users = now, f.users, 0
	}
	if s.second != now {
		s.second, s.used = now, 0
		f.users++
	}
	s.used += n
	used, users := s.used, max(f.users, f.before)
	f.fmu.Unlock()
	f.mu.Lock()
	greedy := users > 1 && used > f.rate/float64(users) && f.tokens+time.Since(f.last).Seconds()*f.rate < f.burst/2
	f.mu.Unlock()
	return !greedy && f.Bucket.Allow(n)
}

// Keyed keeps one bucket per key (an IP prefix, a peer) and forgets idle ones,
// so an attacker with many addresses cannot fill our memory.
type Keyed[K comparable] struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	max   int
	m     map[K]*Bucket
	swept time.Time
}

func NewKeyed[K comparable](rate, burst float64, maxKeys int) *Keyed[K] {
	return &Keyed[K]{rate: rate, burst: burst, max: maxKeys, m: map[K]*Bucket{}}
}

func (k *Keyed[K]) Allow(key K, n float64) bool {
	k.mu.Lock()
	b := k.m[key]
	if b == nil {
		// Cleaning up is expensive, so at most once a second: an attacker must not
		// be able to keep us busy with it.
		if len(k.m) >= k.max && time.Since(k.swept) > time.Second {
			k.swept = time.Now()
			idle := time.Now().Add(-time.Duration(k.burst / k.rate * float64(time.Second)))
			for x, v := range k.m {
				v.mu.Lock()
				old := v.last.Before(idle)
				v.mu.Unlock()
				if old { // a full bucket carries no information
					delete(k.m, x)
				}
			}
		}
		if len(k.m) >= k.max {
			k.mu.Unlock()
			return false // under attack: refuse newcomers, keep serving known keys
		}
		b = NewBucket(k.rate, k.burst)
		k.m[key] = b
	}
	k.mu.Unlock()
	return b.Allow(n)
}

// Replay remembers fingerprints for a while with constant memory (two rotating
// Bloom filters). Relays use it to drop cells that were seen before.
type Replay struct {
	mu       sync.Mutex
	a, b     []uint64
	mask     uint64
	n, limit int
	window   time.Duration
	turned   time.Time
}

// NewReplay uses 2 * 2^bits/8 bytes. The false positive rate stays below 1e-4.
func NewReplay(bits int, window time.Duration) *Replay {
	size := 1 << bits
	return &Replay{a: make([]uint64, size/64), b: make([]uint64, size/64), mask: uint64(size - 1),
		limit: size / 40, window: window, turned: time.Now()}
}

// Seen reports whether the fingerprint was used before, and records it.
// h1 and h2 must be unpredictable: we take them from ciphertext.
func (r *Replay) Seen(h1, h2 uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n >= r.limit || (r.n&1023 == 0 && time.Since(r.turned) > r.window) {
		r.a, r.b = r.b, r.a
		clear(r.a)
		r.n, r.turned = 0, time.Now()
	}
	inA, inB := true, true
	h2 |= 1
	for i := range uint64(4) {
		p := (h1 + i*h2) & r.mask
		w, m := p>>6, uint64(1)<<(p&63)
		if r.a[w]&m == 0 {
			inA = false
			r.a[w] |= m
		}
		if r.b[w]&m == 0 {
			inB = false
		}
	}
	r.n++
	return inA || inB
}
