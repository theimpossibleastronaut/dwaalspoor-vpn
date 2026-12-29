package node

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"time"
)

// Home is where this program and its releases live.
const Home = "https://github.com/theimpossibleastronaut/dwaalspoor-vpn"

var (
	ErrNoRelease = errors.New("GitHub does not tell which version is the newest")

	reRelease = regexp.MustCompile(`^` + regexp.QuoteMeta(Home) + `/releases/tag/v([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})$`)
	latestTLS = &tls.Config{MinVersion: tls.VersionTLS12} // replaced in tests
	latest    = Latest                                    // these two as well
	discovery = 10 * time.Minute                          // to find a first exit in
)

// Latest asks GitHub for the number of the newest release. GitHub answers with the
// address of that release, and only the number in it is used: nothing is downloaded,
// and nothing that somebody else wrote ends up on a screen. dial is the way to get
// there, or nil for the ordinary one.
func Latest(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	q, err := http.NewRequestWithContext(ctx, "HEAD", Home+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	q.Header.Set("User-Agent", "dwaalspoor-vpn") // no version, no system
	res, err := (&http.Transport{DialContext: dial, TLSClientConfig: latestTLS.Clone(), DisableKeepAlives: true}).RoundTrip(q)
	if err != nil {
		return "", err
	}
	res.Body.Close()
	m := reRelease.FindStringSubmatch(res.Header.Get("Location"))
	if m == nil {
		return "", ErrNoRelease
	}
	return m[1], nil
}

// Newer tells whether version a comes after b. Something that was not built as a
// release has no number, and is never older or newer.
func Newer(a, b string) bool {
	x, y := make([]int, 3), make([]int, 3)
	for s, v := range map[string][]int{a: x, b: y} {
		if n, _ := fmt.Sscanf(s, "%d.%d.%d", &v[0], &v[1], &v[2]); n != 3 {
			return false
		}
	}
	return slices.Compare(x, y) > 0
}

// lookForUpdate asks once a day, and an hour later when that fails. It only tells the
// owner. Through an exit when there is one: then GitHub does not see who asks. Without
// one it goes like the traffic of any other program, so in full mode never around the
// tunnel. An exit that the owner chose is always waited for.
func (n *Node) lookForUpdate() {
	n.mu.Lock()
	on, chosen := n.Cfg.Node.Updates, n.Cfg.VPN.Exit != "auto"
	n.mu.Unlock()
	b, _ := n.St.Get("update-at")
	if !on || len(b) == 8 && time.Since(time.Unix(int64(binary.BigEndian.Uint64(b)), 0)).Abs() < 24*time.Hour {
		return
	}
	var dial func(context.Context, string, string) (net.Conn, error)
	if n.Seed { // it has no use for an exit
	} else if _, _, ok := n.PickExit(); !ok && (chosen || time.Since(n.started) < discovery) {
		return // maybe we only have to find it yet
	} else if ok {
		dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			return n.Net.Dial(ctx, host, 443)
		}
	}
	v, err := latest(n.ctx, dial)
	at := time.Now()
	if err != nil {
		n.Log.Info("node", "cannot look for a newer version: %v", err)
		at = at.Add(-23 * time.Hour)
	} else {
		n.mu.Lock()
		was := n.newest
		n.newest = v
		n.mu.Unlock()
		if v != was && Newer(v, Version) {
			n.Log.Warn("node", "version %s is available, this is %s: %s/releases/latest", v, Version, Home)
		}
		n.St.Put("update", []byte(v)) // to know it at once after a restart
	}
	n.St.Put("update-at", binary.BigEndian.AppendUint64(nil, uint64(at.Unix())))
}
