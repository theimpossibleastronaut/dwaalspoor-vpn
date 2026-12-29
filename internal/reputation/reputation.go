// Package reputation turns behaviour into a trust score from 0 to 100.
//
//	score = 40% own experience + 20% age + 20% reachability + 20% consensus
//
// Three design rules make it hard to game:
//   - Newcomers start low, not neutral. Throwing away a bad identity and
//     starting again is never profitable.
//   - Age counts from the moment WE first saw a router. It cannot be claimed.
//   - The opinion of others can move the score by at most 20 points, is
//     weighted by the score of the reporter, uses the median and counts one
//     vote per network range. A thousand fake routers in one datacenter are
//     one vote.
package reputation

import (
	"encoding/json"
	"math"
	"sort"
	"sync"
	"time"
)

type Record struct {
	mu        sync.Mutex
	Good      float64   `json:"g"` // decaying counters
	Bad       float64   `json:"b"`
	Reach     float64   `json:"r"` // moving average of reachability probes, 0..1
	Probes    int       `json:"p"`
	Consensus float64   `json:"c"` // 0..1, 0.5 is unknown
	Votes     int       `json:"v"`
	First     time.Time `json:"f"`
	Decayed   time.Time `json:"d"`
	BanUntil  time.Time `json:"u"`
	BanReason string    `json:"w"`
	Strikes   int       `json:"s"`
}

const halfLife = 3 * 24 * time.Hour

func New(now time.Time) *Record {
	return &Record{Consensus: 0.5, Reach: 0.5, First: now, Decayed: now}
}

func Decode(b []byte, now time.Time) *Record {
	r := New(now)
	if json.Unmarshal(b, r) != nil || r.First.IsZero() || r.First.After(now) {
		return New(now)
	}
	return r
}

func (r *Record) Encode() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, _ := json.Marshal(r)
	return b
}

func (r *Record) decay(now time.Time) {
	if d := now.Sub(r.Decayed); d > time.Minute {
		f := math.Pow(0.5, float64(d)/float64(halfLife))
		r.Good *= f
		r.Bad *= f
		r.Decayed = now
	}
}

// Observe records the outcome of real work: a tunnel, a lookup, a store.
func (r *Record) Observe(ok bool, weight float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.decay(time.Now())
	if ok {
		r.Good = min(r.Good+weight, 500)
	} else {
		r.Bad = min(r.Bad+weight, 500)
	}
}

// Probe records whether the router answered at all.
func (r *Record) Probe(ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v := 0.0
	if ok {
		v = 1
	}
	r.Reach = 0.85*r.Reach + 0.15*v
	r.Probes++
}

// Punish is for provable protocol violations. Bans grow with every strike.
func (r *Record) Punish(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Strikes++
	r.Bad = min(r.Bad+20, 500)
	d := min(time.Duration(math.Pow(4, float64(min(r.Strikes, 6))))*10*time.Minute, 7*24*time.Hour)
	r.BanUntil, r.BanReason = time.Now().Add(d), reason
}

func (r *Record) Banned() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Now().Before(r.BanUntil)
}

type Parts struct {
	Direct, Age, Reach, Consensus float64 // each 0..1
	Score                         float64 // 0..100
	Votes                         int
	Banned                        bool
	Reason                        string
}

func (r *Record) Parts(now time.Time) Parts {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.decay(now)
	p := Parts{Reach: r.Reach, Consensus: r.Consensus, Votes: r.Votes, Banned: now.Before(r.BanUntil), Reason: r.BanReason}
	// Beta(1,2) prior: without evidence the expectation is 1/3.
	p.Direct = (r.Good + 1) / (r.Good + r.Bad + 3)
	p.Age = 1 - math.Exp(-now.Sub(r.First).Hours()/24/10) // 50% after a week
	p.Score = 100 * (0.40*p.Direct + 0.20*p.Age + 0.20*p.Reach + 0.20*p.Consensus)
	if p.Banned {
		p.Score = 0
	}
	return p
}

func (r *Record) Score() float64 { return r.Parts(time.Now()).Score }

// Opinion is what we tell others: only reachability and proven violations,
// rounded to four steps. Tunnel experience is never shared, because that would
// reveal who we build tunnels with.
func (r *Record) Opinion() uint8 {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case time.Now().Before(r.BanUntil):
		return 1
	case r.Probes < 3:
		return 0 // no opinion
	case r.Reach < 0.4:
		return 2
	case r.Reach < 0.8:
		return 3
	}
	return 4
}

var opinionValue = [5]float64{0.5, 0, 0.3, 0.6, 1}

type Vote struct {
	Opinion uint8
	Weight  float64 // score of the reporter
	Range   string  // network range of the reporter
}

// Merge takes the weighted median of one vote per network range, from three on:
// of two votes, a single liar can already be half.
func (r *Record) Merge(votes []Vote) {
	best := map[string]Vote{}
	for _, v := range votes {
		if v.Opinion == 0 || int(v.Opinion) >= len(opinionValue) || v.Weight < 40 {
			continue // newcomers, at 33, have no say
		}
		if o, ok := best[v.Range]; !ok || v.Weight > o.Weight {
			best[v.Range] = v
		}
	}
	if len(best) < 3 {
		return
	}
	l := make([]Vote, 0, len(best))
	total := 0.0
	for _, v := range best {
		l = append(l, v)
		total += v.Weight
	}
	sort.Slice(l, func(i, j int) bool { return opinionValue[l[i].Opinion] < opinionValue[l[j].Opinion] })
	sum := 0.0
	for _, v := range l {
		if sum += v.Weight; sum >= total/2 {
			r.mu.Lock()
			r.Consensus = 0.7*r.Consensus + 0.3*opinionValue[v.Opinion]
			r.Votes = len(l)
			r.mu.Unlock()
			return
		}
	}
}
