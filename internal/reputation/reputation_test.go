package reputation

import (
	"testing"
	"time"
)

func TestScoreLifecycle(t *testing.T) {
	now := time.Now()
	fresh := New(now)
	if s := fresh.Score(); s > 40 {
		t.Fatal("a newcomer starts too high:", s)
	}
	old := New(now.AddDate(0, 0, -30))
	old.Decayed = now
	for range 50 {
		old.Observe(true, 1)
		old.Probe(true)
	}
	if s := old.Score(); s < 80 {
		t.Fatal("a proven router scores too low:", s)
	}
	old.Punish("test")
	if old.Score() != 0 || !old.Banned() {
		t.Fatal("ban without effect")
	}
}

func TestSybilVotes(t *testing.T) {
	r := New(time.Now())
	r.Consensus = 0.9
	votes := []Vote{{4, 80, "a"}, {4, 70, "b"}, {4, 75, "c"}}
	for range 1000 { // a thousand liars in one range, and a thousand newcomers
		votes = append(votes, Vote{1, 90, "evil"}, Vote{1, 10, "new"})
	}
	r.Merge(votes)
	if r.Consensus < 0.9 {
		t.Fatal("sybils moved the consensus to", r.Consensus)
	}
	r.Merge([]Vote{{1, 90, "evil"}, {1, 90, "bad"}})
	if r.Consensus < 0.9 {
		t.Fatal("two networks are enough to move the consensus to", r.Consensus)
	}
}
