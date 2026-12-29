package node

import (
	"testing"

	"dwaalspoor-vpn/internal/netdb"
)

func TestJudge(t *testing.T) {
	good := func() Integrity {
		return Integrity{TestsOK: 99, TestsLost: 1, Census: netdb.Census{Nodes: 60, Met: 20, Networks: 15, Largest: 3}}
	}
	for _, c := range []struct {
		what            string
		f               func(i *Integrity)
		verdict, reason string
	}{
		{"healthy", func(i *Integrity) {}, "good", ""},
		{"just started", func(i *Integrity) { i.TestsOK, i.TestsLost = 3, 0 }, "measuring", ""},
		{"alone", func(i *Integrity) { i.TestsOK, i.TestsLost, i.Nodes = 0, 0, 0 }, "measuring", ""},
		{"some loss", func(i *Integrity) { i.TestsLost = 20 }, "warn", "tests"},
		{"much loss", func(i *Integrity) { i.TestsLost = 80 }, "bad", "tests"},
		{"one bad test of five", func(i *Integrity) { i.TestsOK, i.TestsLost = 4, 1 }, "good", ""},
		{"one owner has most nodes", func(i *Integrity) { i.Largest = 11 }, "warn", "spread"},
		{"half is not most", func(i *Integrity) { i.Largest = 10 }, "good", ""},
		{"disputed name", func(i *Integrity) { i.Conflicts = 1 }, "warn", "names"},
		{"changed audit log is the worst", func(i *Integrity) { i.TestsLost, i.AuditError = 80, "row 3" }, "bad", "audit"},
	} {
		i := good()
		c.f(&i)
		if i.judge(); i.Verdict != c.verdict || i.Reason != c.reason {
			t.Errorf("%s: %s %s", c.what, i.Verdict, i.Reason)
		}
	}
}
