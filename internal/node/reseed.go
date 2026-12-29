package node

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/osnet"
)

// A newcomer knows nobody. A reseed server is an ordinary web server with one
// small file that lists the seeds of a network. The file can change, so seeds
// can move without anybody changing a setting.
//
// What it can do wrong: send a newcomer to a false network of its own. That is
// why it is only asked when we know no other node at all, only over HTTPS, and
// never when the seeds are in the settings. It cannot read or change anything.

// ReseedPath is where the file lives on the web server.
const ReseedPath = "/.well-known/dwaalspoor.json"

// Reseed is the content of that file.
type Reseed struct {
	Format  int      `json:"format"` // 1
	Network string   `json:"network"`
	PowBits int      `json:"identity_pow_bits"`
	Seeds   []string `json:"seeds"` // host:port#hash
}

var (
	ErrReseedHost  = errors.New("a reseed server is a host name, like seeds.example.org")
	ErrReseedFile  = errors.New("the reseed server does not have a valid list of seeds")
	ErrReseedOther = errors.New("the reseed server is for another network")
	ErrReseedDown  = errors.New("the reseed server does not answer")

	reHost = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}(:[0-9]{1,5})?$`)

	testLookup func(context.Context, string) ([]netip.Addr, error)
	reseedTLS  = &tls.Config{MinVersion: tls.VersionTLS13} // replaced in tests
)

// CleanReseed accepts what people paste, like https://seeds.example.org/.
func CleanReseed(s string) (string, error) {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "https://"), "/")
	if len(s) > 253 || !reHost.MatchString(s) {
		return "", ErrReseedHost
	}
	return s, nil
}

// Valid checks a list before it is used or published.
func (r *Reseed) Valid() error {
	if r.Format != 1 || r.Network == "" || len(r.Network) > 64 || r.PowBits < 0 || r.PowBits > 20 || len(r.Seeds) == 0 || len(r.Seeds) > 100 {
		return ErrReseedFile
	}
	for _, s := range r.Seeds {
		at, h, _ := strings.Cut(s, "#")
		host, port, err := net.SplitHostPort(at)
		if _, e := ident.ParseHash(h); e != nil || err != nil || host == "" || port == "" || len(s) > 400 {
			return fmt.Errorf("%w: %q", ErrReseedFile, s)
		}
		for _, c := range []byte(s) { // ends up on screens
			if c <= 0x20 || c > 0x7e {
				return ErrReseedFile
			}
		}
	}
	return nil
}

// direct removes the route around our tunnel when the connection closes.
type direct struct {
	net.Conn
	ip   netip.Addr
	once sync.Once
}

func (d *direct) Close() error {
	d.once.Do(func() { osnet.OnRemote(d.ip, false) })
	return d.Conn.Close()
}

// FetchReseed gets the list. lookup may be nil for the resolver of the system.
func FetchReseed(ctx context.Context, host, family string, lookup func(context.Context, string) ([]netip.Addr, error)) (*Reseed, error) {
	host, err := CleanReseed(host)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	d := &net.Dialer{Timeout: 8 * time.Second, Control: osnet.Control}
	c := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // the name is the trust
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: reseedTLS.Clone(), DisableKeepAlives: true, DialContext: func(ctx context.Context, _, a string) (net.Conn, error) {
			nw := map[string]string{"ipv4": "tcp4", "ipv6": "tcp6"}[family]
			if nw == "" {
				nw = "tcp"
			}
			h, p, _ := net.SplitHostPort(a)
			if lookup == nil {
				return d.DialContext(ctx, nw, a)
			}
			ips, err := lookup(ctx, h)
			for _, ip := range ips {
				osnet.OnRemote(ip, true) // on BSD this is what keeps us out of our own tunnel
				var c net.Conn
				if c, err = d.DialContext(ctx, nw, net.JoinHostPort(ip.String(), p)); err == nil {
					return &direct{Conn: c, ip: ip}, nil
				}
				osnet.OnRemote(ip, false)
			}
			return nil, errors.Join(ErrReseedDown, err)
		}},
	}
	q, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+ReseedPath, nil)
	if err != nil {
		return nil, ErrReseedHost
	}
	q.Header.Set("User-Agent", "dwaalspoor-vpn") // no version, no system
	res, err := c.Do(q)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReseedDown, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %d", ErrReseedFile, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	r := &Reseed{}
	if err != nil || json.Unmarshal(b, r) != nil { // unknown fields are fine: from a newer version
		return nil, ErrReseedFile
	}
	if err := r.Valid(); err != nil {
		return nil, err
	}
	return r, nil
}

// seeds returns the seeds to try. Without any in the settings it asks the
// reseed server when alone is set: no known node answers. Otherwise the list of
// last time is good enough, and it is refreshed once a week at most: that server
// should not be able to follow who is online.
func (n *Node) seeds(ctx context.Context, alone bool) []string {
	if l := n.Cfg.Network.Seeds; len(l) > 0 || n.Cfg.Network.Reseed == "" || n.Seed {
		return append([]string(nil), l...)
	}
	n.mu.Lock()
	if n.reseeded == nil {
		if b, ok := n.St.Get("reseed"); ok {
			json.Unmarshal(b, &n.reseeded)
		}
	}
	list := n.reseeded
	ask := time.Now().After(n.reseedAt)
	if !alone {
		n.reseedOK = 0
		b, _ := n.St.Get("reseed-at")
		ask = ask && (len(b) != 8 || time.Since(time.Unix(int64(binary.BigEndian.Uint64(b)), 0)) > 7*24*time.Hour)
	}
	n.mu.Unlock()
	if !ask {
		return append([]string(nil), list...)
	}
	r, err := FetchReseed(ctx, n.Cfg.Network.Reseed, n.Cfg.Listen.Family, n.lookup)
	if err == nil && (r.Network != n.Cfg.Network.ID || r.PowBits != n.Cfg.Network.PowBits) {
		err = ErrReseedOther
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.reseedErr = err
	if err != nil {
		n.reseedN++
		n.reseedAt = time.Now().Add(min(5*time.Second<<min(n.reseedN, 10), time.Hour))
		n.Log.Warn("seed", "reseed: %v", err)
		return append([]string(nil), list...)
	}
	// When its list does not help, asking often only tells that server how long we
	// are here.
	n.reseedN, n.reseedAt = 0, time.Now().Add(10*time.Minute<<min(n.reseedOK, 5))
	n.reseedOK++
	n.reseeded = r.Seeds
	if b, err := json.Marshal(r.Seeds); err == nil {
		n.St.Put("reseed", b)
		n.St.Put("reseed-at", binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix())))
	}
	n.Log.Info("seed", "the reseed server knows %d seeds", len(r.Seeds))
	return append([]string(nil), r.Seeds...)
}

// lookup finds the addresses of a host name, and remembers them. In full mode
// DNS goes through the tunnel, and there is no tunnel before we found a seed.
func (n *Node) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	if testLookup != nil {
		return testLookup(ctx, host)
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	ips, err := net.DefaultResolver.LookupNetIP(c, "ip", host)
	cancel()
	key := "dns:" + host
	if err == nil && len(ips) > 0 {
		var b []byte
		for _, a := range ips {
			x := a.As16()
			b = append(b, x[:]...)
		}
		n.St.Put(key, b)
		return ips, nil
	}
	if b, ok := n.St.Get(key); ok {
		ips = nil
		for ; len(b) >= 16; b = b[16:] {
			ips = append(ips, netip.AddrFrom16([16]byte(b[:16])).Unmap())
		}
		return ips, nil
	}
	return nil, err
}

// warmUp looks up the names we need while the DNS of the system still works.
func (n *Node) warmUp(ctx context.Context) {
	names := []string{strings.Split(n.Cfg.Network.Reseed, ":")[0]}
	if len(n.Cfg.Network.Seeds) > 0 {
		names = nil
		for _, s := range n.Cfg.Network.Seeds {
			at, _, _ := strings.Cut(s, "#")
			if h, _, err := net.SplitHostPort(at); err == nil {
				names = append(names, h)
			}
		}
	}
	for _, h := range names {
		if h != "" {
			n.lookup(ctx, h)
		}
	}
}
