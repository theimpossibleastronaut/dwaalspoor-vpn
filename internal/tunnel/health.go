package tunnel

import (
	"sync"
	"time"
)

// Health counts the tunnel tests of the last hour. A test is a packet to
// ourselves, out through one tunnel and back in through another. It only comes
// back when every relay did its work and nobody touched a single byte.
type Health struct {
	mu   sync.Mutex
	slot [13]struct {
		at       int64
		ok, lost int
	}
}

const slotTime = 300 // seconds

func (h *Health) add(now time.Time, ok bool) {
	at := now.Unix() / slotTime
	h.mu.Lock()
	defer h.mu.Unlock()
	s := &h.slot[at%int64(len(h.slot))]
	if s.at != at {
		s.at, s.ok, s.lost = at, 0, 0
	}
	if ok {
		s.ok++
	} else {
		s.lost++
	}
}

func (h *Health) Hour(now time.Time) (ok, lost int) {
	from := now.Unix()/slotTime - 12
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, s := range h.slot {
		if s.at >= from {
			ok, lost = ok+s.ok, lost+s.lost
		}
	}
	return
}
