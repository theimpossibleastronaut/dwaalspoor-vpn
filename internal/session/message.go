package session

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/tunnel"
)

// First byte of every packet in a tunnel.
const (
	packetData     = tunnel.PacketData
	packetFragment = 2
)

const (
	fragHeader = 13
	fragData   = tunnel.PacketSize - fragHeader
	maxFrags   = 64
)

// Fragments splits a message that does not fit in one cell.
func Fragments(msg []byte) ([][]byte, error) {
	n := (len(msg) + fragData - 1) / fragData
	if n == 0 || n > maxFrags {
		return nil, errors.New("session: message too large")
	}
	id := rand.Uint64()
	out := make([][]byte, n)
	for i := range out {
		part := msg[i*fragData : min(len(msg), (i+1)*fragData)]
		b := make([]byte, tunnel.PacketSize)
		b[0] = packetFragment
		binary.BigEndian.PutUint64(b[1:], id)
		b[9], b[10] = byte(i), byte(n)
		binary.BigEndian.PutUint16(b[11:], uint16(len(part)))
		copy(b[fragHeader:], part)
		out[i] = b
	}
	return out, nil
}

// Assembler joins fragments. Whether somebody did the work for a message shows
// only when it is complete, so anyone can send loose fragments for free. When it
// is full, the oldest unfinished message goes. A real message is complete within a
// second, so junk only gets in its way when it fills all the room in that time.
type Assembler struct {
	mu    sync.Mutex
	m     map[uint64]*partial
	order []uint64 // oldest first, also with some that are finished
	held  int      // fragments
}
type partial struct {
	parts [][]byte
	left  int
	at    time.Time
}

const (
	maxHeld     = 8192 // about 11 MB, or 86 Mbit/s of junk
	maxPatience = 30 * time.Second
)

func (a *Assembler) Add(b []byte) []byte {
	if len(b) != tunnel.PacketSize {
		return nil
	}
	id, i, n, l := binary.BigEndian.Uint64(b[1:]), int(b[9]), int(b[10]), int(binary.BigEndian.Uint16(b[11:]))
	if n == 0 || n > maxFrags || i >= n || l > fragData {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[uint64]*partial{}
	}
	for len(a.order) > 0 {
		if p := a.m[a.order[0]]; p != nil && a.held < maxHeld && time.Since(p.at) < maxPatience {
			break
		}
		a.drop(a.order[0])
		a.order = a.order[1:]
	}
	if len(a.order) > 2*maxHeld {
		a.order = slices.DeleteFunc(a.order, func(id uint64) bool { return a.m[id] == nil })
	}
	p := a.m[id]
	if p == nil {
		p = &partial{parts: make([][]byte, n), left: n, at: time.Now()}
		a.m[id], a.order = p, append(a.order, id)
	}
	if len(p.parts) != n || p.parts[i] != nil {
		return nil
	}
	p.parts[i] = append([]byte{}, b[fragHeader:fragHeader+l]...)
	a.held++
	if p.left--; p.left > 0 {
		return nil
	}
	a.drop(id)
	var out []byte
	for _, x := range p.parts {
		out = append(out, x...)
	}
	return out
}

func (a *Assembler) drop(id uint64) {
	if p := a.m[id]; p != nil {
		a.held -= len(p.parts) - p.left
		delete(a.m, id)
	}
}
