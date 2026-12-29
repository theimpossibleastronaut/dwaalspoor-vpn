package session

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/tunnel"
)

// First byte of every packet in a tunnel. 3 is tunnel.PacketLoop.
const (
	packetData     = 1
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

// Assembler joins fragments. Memory is bounded: when it is full, the oldest
// unfinished message is dropped, so junk cannot block new messages for long.
type Assembler struct {
	mu sync.Mutex
	m  map[uint64]*partial
}
type partial struct {
	parts [][]byte
	left  int
	at    time.Time
}

const maxPartials = 128

func (a *Assembler) Add(b []byte) []byte {
	id, i, n, l := binary.BigEndian.Uint64(b[1:]), int(b[9]), int(b[10]), int(binary.BigEndian.Uint16(b[11:]))
	if n == 0 || n > maxFrags || i >= n || l > fragData {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[uint64]*partial{}
	}
	p := a.m[id]
	if p == nil {
		if len(a.m) >= maxPartials {
			// Never compare with the current time: the clock of Windows stands
			// still for milliseconds, and then nothing would be "older".
			var old uint64
			var t time.Time
			for k, v := range a.m {
				if t.IsZero() || v.at.Before(t) {
					old, t = k, v.at
				}
			}
			delete(a.m, old)
		}
		p = &partial{parts: make([][]byte, n), left: n, at: time.Now()}
		a.m[id] = p
	}
	if len(p.parts) != n || p.parts[i] != nil {
		return nil
	}
	p.parts[i] = append([]byte{}, b[fragHeader:fragHeader+l]...)
	if p.left--; p.left > 0 {
		return nil
	}
	delete(a.m, id)
	var out []byte
	for _, x := range p.parts {
		out = append(out, x...)
	}
	return out
}
