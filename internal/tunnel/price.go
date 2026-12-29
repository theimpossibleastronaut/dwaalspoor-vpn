package tunnel

import (
	"errors"
	"time"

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
	at   time.Time
}

// errPrice: a relay wants to see work. The next attempt brings it.
var errPrice = errors.New("tunnel: a relay is busy and asks for proof of work")

// workFor is the puzzle. The seed is secret and only used once, so work cannot be
// used for another relay or another tunnel.
func workFor(relay ident.Hash, seed []byte) []byte {
	return append(append([]byte("dwaalspoor/v1 tunnel "), relay[:]...), seed...)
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

func (m *Manager) priceOf(h ident.Hash) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if p, ok := m.prices[h]; ok && time.Since(p.at) < priceAge {
		return p.bits
	}
	return 0
}

func (m *Manager) setPrice(h ident.Hash, bits int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.prices) < 10000 {
		m.prices[h] = price{bits, time.Now()}
	}
}
