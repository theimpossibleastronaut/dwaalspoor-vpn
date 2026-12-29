package node

import (
	"time"

	"dwaalspoor-vpn/internal/backup"
	"dwaalspoor-vpn/internal/netdb"
)

// Integrity answers one question: can I trust what this network does for me?
// Everything in it is measured by this node itself. Claims of others are not in it.
type Integrity struct {
	Verdict string `json:"verdict"` // good, warn, bad, or measuring
	Reason  string `json:"reason"`  // tests, spread, names or audit; empty when good

	TestsOK   int `json:"tests_ok"` // tunnel tests in the last hour
	TestsLost int `json:"tests_lost"`
	netdb.Census
	Forged    uint64 `json:"forged_records"` // since the start
	Conflicts uint64 `json:"name_conflicts"`

	AuditRows  int    `json:"audit_rows"`
	AuditError string `json:"audit_error"` // empty when every row fits
	AgentToday int    `json:"agent_actions_24h"`
	Backup     int64  `json:"last_backup"` // 0: never
}

const auditEvery = 10 * time.Minute

func (n *Node) Integrity() Integrity {
	i := Integrity{Census: n.TM.Census(), Forged: n.forged.Load(), Conflicts: n.conflicts.Load(),
		AgentToday: n.St.AuditSince("agent:", time.Now().Add(-24*time.Hour)), Backup: backup.Last(n.St)}
	i.TestsOK, i.TestsLost = n.TM.Health.Hour(time.Now())
	n.auditMu.Lock()
	if time.Since(n.auditAt) > auditEvery { // reading every row takes a moment
		n.checkAudit()
	}
	i.AuditRows, i.AuditError = n.auditRows, n.auditErr
	n.auditMu.Unlock()
	i.judge()
	return i
}

// CheckAudit reads the whole audit log now.
func (n *Node) CheckAudit() (int, string) {
	n.auditMu.Lock()
	defer n.auditMu.Unlock()
	n.checkAudit()
	return n.auditRows, n.auditErr
}

func (n *Node) checkAudit() {
	rows, err := n.St.AuditCheck()
	was := n.auditErr
	n.auditAt, n.auditRows, n.auditErr = time.Now(), rows, ""
	if err != nil {
		if n.auditErr = err.Error(); was != n.auditErr {
			n.Log.Error("audit", "%v", err)
		}
	}
}

// judge picks the worst problem. The limits are wide: some tunnels always fail,
// because the computers of other people go off without a word.
func (i *Integrity) judge() {
	tests := i.TestsOK + i.TestsLost
	rate := float64(i.TestsOK) / float64(max(tests, 1))
	switch {
	case i.AuditError != "":
		i.Verdict, i.Reason = "bad", "audit"
	case tests >= 10 && rate < 0.7:
		i.Verdict, i.Reason = "bad", "tests"
	case tests < 5 || i.Nodes == 0:
		i.Verdict = "measuring"
	case tests >= 10 && rate < 0.9:
		i.Verdict, i.Reason = "warn", "tests"
	case i.Nodes >= 3 && i.Largest*2 > i.Nodes:
		i.Verdict, i.Reason = "warn", "spread"
	case i.Conflicts > 0:
		i.Verdict, i.Reason = "warn", "names"
	default:
		i.Verdict = "good"
	}
}
