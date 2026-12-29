package tunnel

import (
	"bytes"
	"errors"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
)

// A relay has room for a limited number of tunnels, and asking for one is cheap.
// Without anything else, one laptop could fill all relays with tunnels that
// nobody uses, and the network would stand still for everybody.
//
// So a relay that gets full asks for work: a puzzle, that becomes harder when
// there is less room. Normally there is no puzzle. Under an attack somebody who
// needs a few tunnels pays a second of computing time, and somebody who wants all
// of them pays it thousands of times. When a relay is completely full, the tunnel
// with the least work behind it makes place.
const (
	minPrice = 12 // bits: less than a millisecond
	maxPrice = 24 // about a second
	priceAge = 10 * time.Minute
)

type price struct {
	bits int
	dare [8]byte
	at   time.Time
}

// challenge is a number that a relay gives with its price, and that has to be in
// the work. Without it, somebody could do the work for thousands of tunnels in
// advance. The one before it still counts: work takes time.
type challenge struct {
	mu       sync.Mutex
	at       time.Time
	cur, old [8]byte
}

func (c *challenge) roll() {
	now := time.Now()
	if now.Sub(c.at) < priceAge {
		return
	}
	if c.old = c.cur; now.Sub(c.at) > 2*priceAge {
		c.old = [8]byte(cryptox.Random(8))
	}
	c.cur, c.at = [8]byte(cryptox.Random(8)), now
}

func (c *challenge) now() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.roll()
	return bytes.Clone(c.cur[:])
}

func (c *challenge) work(relay ident.Hash, seed []byte, nonce uint64) int {
	c.mu.Lock()
	c.roll()
	cur, old := c.cur, c.old
	c.mu.Unlock()
	return max(cryptox.Work(workFor(relay, seed, cur), nonce), cryptox.Work(workFor(relay, seed, old), nonce))
}

// errPrice: a relay wants to see work. The next attempt brings it.
var errPrice = errors.New("tunnel: a relay is busy and asks for proof of work")

// workFor is the puzzle. The seed is secret and only used once, so work cannot be
// used for another relay or another tunnel. A relay from before 0.5 gives no
// challenge.
func workFor(relay ident.Hash, seed []byte, dare [8]byte) []byte {
	b := append(append([]byte("dwaalspoor/v1 tunnel "), relay[:]...), seed...)
	if dare != [8]byte{} {
		b = append(b, dare[:]...)
	}
	return b
}

// priceNow is what a place costs here at this moment. m.mu is held.
func (m *Manager) priceNow() int {
	fill := float64(len(m.parts)) / float64(m.maxParts.Load())
	if fill < 0.5 {
		return 0
	}
	return min(minPrice+int((fill-0.5)*2*(maxPrice-minPrice)), maxPrice)
}

// replaceCheapest makes room for a tunnel with this much work, when there is one
// with less. m.mu is held.
func (m *Manager) replaceCheapest(work int) bool {
	var worst uint32
	low := work
	for id, e := range m.parts {
		if e.work < low {
			worst, low = id, e.work
		}
	}
	if low == work {
		return false
	}
	e := m.parts[worst]
	m.forget(worst)
	go func() { // the owner can look for another one, and the other relays get their place back
		m.sayBroken(e.next.Hash, e.nextID)
		m.sayBroken(e.prev, worst)
	}()
	return true
}

func (m *Manager) priceOf(h ident.Hash) price {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if p := m.prices[h]; time.Since(p.at) < priceAge {
		return p
	}
	return price{}
}

func (m *Manager) setPrice(h ident.Hash, p price) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.at = time.Now(); len(m.prices) < 10000 {
		m.prices[h] = p
	}
}
