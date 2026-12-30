package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/control"
	"dwaalspoor-vpn/internal/node"
)

func free(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestMemoryLimit(t *testing.T) {
	for in, want := range map[string]int64{
		"MemTotal:         126976 kB\nMemFree:  1 kB\n": 62 << 20,
		"MemTotal:       16234876 kB\n":                 16234876 << 9,
		"":                                              math.MaxInt64, "MemFree: 5 kB": math.MaxInt64, "MemTotal: 0 kB": math.MaxInt64,
	} {
		if got := memoryLimit(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}

// A node starts again in the same process, and what is restarted without luck
// goes back to what worked. This runs the same code as "dwaalspoor-vpn run".
func TestRestart(t *testing.T) {
	old, errOut := dir, os.Stderr
	dir = t.TempDir()
	os.Stderr, _ = os.Open(os.DevNull)
	defer func() { dir, os.Stderr = old, errOut }()
	c, _ := config.Load(dir)
	c.VPN.Adapter, c.Listen.UPnP, c.Network.Reseed, c.Listen.Bind, c.Dev.AllowPrivate = "none", false, "", "127.0.0.1", true
	c.Control.Listen, c.Socks.Listen, c.Network.PowBits = free(t), free(t), 1
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- run(ctx, false, &overrides{}) }()
	defer func() {
		stop()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()

	var cl *client
	status := func() (s node.Status) {
		t.Helper()
		for range 100 {
			var err error
			if cl, err = connect(dir); err == nil && cl.do("GET", "/api/status", nil, &s) == nil {
				return s
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("the node does not answer")
		return
	}
	do := func(method, path string, in, out any) {
		t.Helper()
		if err := cl.do(method, path, in, out); err != nil {
			t.Fatal(path, err)
		}
	}
	started := func(why string) {
		t.Helper()
		do("POST", "/api/restart", nil, nil)
		time.Sleep(600 * time.Millisecond) // the answer comes before the restart
		status()
	}
	first := status()

	// Someone is logged in to the GUI.
	var login struct{ URL string }
	do("POST", "/api/login-code", map[string]int{"uid": person()}, &login)
	res, err := http.Get(login.URL)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	_, half, _ := strings.Cut(string(page), `name="half" content="`)
	inside := func() bool {
		r, _ := http.NewRequest("GET", cl.base+"/api/status", nil)
		r.Header.Set("X-Dwaalspoor", half[:64])
		r.AddCookie(res.Cookies()[0])
		x, err := http.DefaultClient.Do(r)
		if err != nil {
			return false
		}
		defer x.Body.Close()
		io.Copy(io.Discard, x.Body)
		return x.StatusCode == 200
	}

	do("POST", "/api/config", map[string]string{"key": "tunnels.count", "value": "4"}, nil)
	if !status().NeedRestart {
		t.Fatal("nobody knows that a restart is needed")
	}
	started("new setting")
	if s := status(); s.NeedRestart || s.Address != first.Address || s.Port != first.Port {
		t.Fatal("after a restart", s.NeedRestart, s.Address, s.Port, first.Port)
	}
	if !inside() {
		t.Error("the restart logged the owner out")
	}

	// A proxy port that is taken stops the start. Everything else must survive.
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	do("POST", "/api/services", config.Service{Name: "web", Port: 80, Target: "127.0.0.1:8080"}, nil)
	do("POST", "/api/config", map[string]string{"key": "socks.listen", "value": busy.Addr().String()}, nil)
	started("broken setting")
	if s := status(); s.Socks != c.Socks.Listen || s.Services != 1 || s.Port != first.Port {
		t.Fatal("not back to what worked:", s.Socks, s.Services, s.Port, first.Port)
	}
	var l []control.AuditLine
	do("GET", "/api/audit?limit=1", nil, &l)
	if len(l) != 1 || l[0].Action != "fallback" || !strings.Contains(l[0].About, busy.Addr().String()) {
		t.Fatal("nobody hears about it", l)
	}

	// A backup of a node with a proxy port that is taken here.
	var b struct{ Data string }
	do("POST", "/api/config", map[string]string{"key": "socks.listen", "value": busy.Addr().String()}, nil)
	do("POST", "/api/backup", map[string]string{"passphrase": "correct horse battery"}, &b)
	do("POST", "/api/config", map[string]string{"key": "socks.listen", "value": c.Socks.Listen}, nil)
	do("DELETE", "/api/services/web", nil, nil)
	do("POST", "/api/restore", map[string]any{"passphrase": "correct horse battery", "data": b.Data, "apply": true}, nil)
	started("broken backup")
	if s := status(); s.Socks != c.Socks.Listen || s.Services != 0 {
		t.Fatal("still with the backup that does not work:", s.Socks, s.Services)
	}

	// Restarting often must not leave anything behind.
	n := runtime.NumGoroutine()
	for range 3 {
		started("again")
	}
	time.Sleep(500 * time.Millisecond)
	if m := runtime.NumGoroutine(); m > n+15 {
		t.Errorf("goroutines stay behind: %d, then %d", n, m)
	}
	if j, _ := json.Marshal(status()); !strings.Contains(string(j), first.Address) {
		t.Error("another address")
	}
}

// Whoever took our port while the node was away never sees the token.
func TestImpostor(t *testing.T) {
	old := dir
	dir = t.TempDir()
	defer func() { dir = old }()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("5e", 32)
	var seen strings.Builder
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Write(&seen)
		io.WriteString(w, strings.Repeat("0", 64))
	})}
	go srv.Serve(l)
	c := &client{"http://" + l.Addr().String(), token}
	err = c.do("GET", "/api/status", nil, nil)
	if !errors.As(err, new(impostor)) || errors.As(err, new(down)) {
		t.Error("error:", err)
	}
	var out strings.Builder
	bridge(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &out, c.base+"/mcp", token)
	srv.Close()
	if !strings.Contains(out.String(), l.Addr().String()) {
		t.Error("the agent does not hear why:", out.String())
	}
	if s := seen.String(); s == "" || strings.Contains(s, token) || strings.Contains(s, "Authorization") {
		t.Error("the impostor saw:", s)
	}
	if err := c.do("GET", "/api/status", nil, nil); !errors.As(err, new(down)) {
		t.Error("nobody there:", err)
	}
}
