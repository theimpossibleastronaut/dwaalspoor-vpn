package limit

import (
	"math/rand/v2"
	"testing"
	"time"
)

func TestReplay(t *testing.T) {
	r := NewReplay(22, time.Hour) // 1 MiB in total
	type k struct{ a, b uint64 }
	var all []k
	wrong := 0
	for range 100000 {
		x := k{rand.Uint64(), rand.Uint64()}
		if r.Seen(x.a, x.b) {
			wrong++
		}
		all = append(all, x)
	}
	if wrong > 40 {
		t.Fatal("too many false positives:", wrong)
	}
	for _, x := range all {
		if !r.Seen(x.a, x.b) {
			t.Fatal("a replay got through")
		}
	}
}

func TestKeyedStaysSmall(t *testing.T) {
	k := NewKeyed[int](0.001, 2, 1000)
	for i := range 100000 { // an attacker with endless addresses
		k.Allow(i, 1)
	}
	if len(k.m) > 1000 {
		t.Fatal("no memory limit")
	}
	if !k.Allow(5, 1) || k.Allow(5, 1) {
		t.Fatal("known keys must keep their own budget")
	}
}

// One user asks a hundred times more than there is. Others with a normal wish must
// not notice, and nothing of the room may stay unused.
func TestFair(t *testing.T) {
	f := &Fair{}
	f.SetRate(1e6, 5e5)
	var greedy Share
	small := make([]Share, 9)
	got, lost, total := 0, 0, 0
	start := time.Now()
	for step := 0; time.Since(start) < 3*time.Second; step++ {
		for range 40 {
			if f.Allow(&greedy, 1400) {
				total += 1400
			}
		}
		if step%20 == 0 { // 9 users of 70 kB/s each: together less than what there is
			for i := range small {
				if f.Allow(&small[i], 1400) {
					got++
					total += 1400
				} else {
					lost++
				}
			}
		}
		time.Sleep(time.Millisecond)
	}
	if lost*50 > got {
		t.Errorf("small users lost %d of %d", lost, got+lost)
	}
	if r := float64(total) / 3 / 1e6; r < 0.9 {
		t.Errorf("only %.0f%% was used", r*100)
	}
}
