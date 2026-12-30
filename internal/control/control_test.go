package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/logx"
	"dwaalspoor-vpn/internal/node"
	"dwaalspoor-vpn/internal/store"
)

func start(t *testing.T) (*Server, string, string) {
	dir := t.TempDir()
	c, _ := config.Load(dir)
	c.VPN.Adapter, c.Socks.Enabled, c.Participate.Enabled, c.Listen.UPnP, c.Network.Reseed = "none", false, false, false, ""
	c.Listen.Bind, c.Control.Listen = "127.0.0.1", "127.0.0.1:0"
	c.MCP.Scopes, c.Node.Language = []string{"status", "services"}, "en"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n, err := node.Start(context.Background(), c, st, logx.New(io.Discard, logx.Info, true), false)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Serve(n, dir, func(bool) {}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); n.Close(); st.Close() })
	a, _ := os.ReadFile(filepath.Join(dir, AdminFile))
	g, _ := os.ReadFile(filepath.Join(dir, AgentFile))
	return s, strings.TrimSpace(string(a)), strings.TrimSpace(string(g))
}

func call(t *testing.T, s *Server, method, path, body string, hdr map[string]string) (int, string, http.Header) {
	t.Helper()
	r, _ := http.NewRequest(method, "http://"+s.Addr()+path, strings.NewReader(body))
	for k, v := range hdr {
		if k == "Host" {
			r.Host = v
		} else {
			r.Header.Set(k, v)
		}
	}
	res, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header
}

type hd = map[string]string

// Safari before version 27 does not keep a Secure cookie on 127.0.0.1.
func TestLoginCookie(t *testing.T) {
	s, admin, _ := start(t)
	const mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/"
	for agent, secure := range map[string]bool{
		mac + "605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15":                      false,
		mac + "537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36":                      true,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:146.0) Gecko/20100101 Firefox/146.0": true,
	} {
		_, b, _ := call(t, s, "POST", "/api/login-code", "", hd{"Authorization": "Bearer " + admin})
		var r struct{ URL string }
		json.Unmarshal([]byte(b), &r)
		_, _, h := call(t, s, "GET", r.URL[strings.Index(r.URL, "/login"):], "", hd{"User-Agent": agent})
		ck := h.Get("Set-Cookie")
		if !strings.Contains(ck, "HttpOnly; ") || !strings.Contains(ck, "SameSite=Strict") || strings.Contains(ck, "; Secure") != secure {
			t.Errorf("%s: %s", agent, ck)
		}
	}
}

func TestNumericQueryBounds(t *testing.T) {
	s, admin, _ := start(t)
	auth := hd{"Authorization": "Bearer " + admin}
	for _, path := range []string{
		"/api/metrics?points=9223372036854775807",
		"/api/logs?level=9223372036854775807&limit=-9223372036854775808",
		"/api/audit?limit=9223372036854775807",
	} {
		if c, b, _ := call(t, s, "GET", path, "", auth); c != 200 {
			t.Errorf("%s: got %d (%s)", path, c, b)
		}
	}
}

func TestDoor(t *testing.T) {
	s, admin, agent := start(t)
	auth := hd{"Authorization": "Bearer " + admin}
	for _, c := range []struct {
		name, method, path string
		h                  hd
		want               int
	}{
		{"admin", "GET", "/api/status", auth, 200},
		{"nobody", "GET", "/api/status", nil, 401},
		{"wrong token", "GET", "/api/status", hd{"Authorization": "Bearer " + strings.Repeat("0", 64)}, 401},
		{"agent token on the admin API", "GET", "/api/config", hd{"Authorization": "Bearer " + agent}, 401},
		{"admin token on MCP", "POST", "/mcp", auth, 401},
		{"DNS rebinding", "GET", "/api/status", hd{"Authorization": "Bearer " + admin, "Host": "evil.example:80"}, 421},
		{"foreign origin", "POST", "/api/stop", hd{"Authorization": "Bearer " + admin, "Origin": "http://evil.example"}, 403},
		{"cross-site", "GET", "/api/status", hd{"Authorization": "Bearer " + admin, "Sec-Fetch-Site": "cross-site"}, 403},
		{"login with a guess", "GET", "/login?code=1", nil, 200},
	} {
		if got, b, _ := call(t, s, c.method, c.path, "{}", c.h); got != c.want {
			t.Errorf("%s: got %d, want %d (%.80s)", c.name, got, c.want, b)
		}
	}
	// A login code works once; the cookie alone cannot change anything.
	_, b, _ := call(t, s, "POST", "/api/login-code", "", auth)
	var r struct{ URL string }
	json.Unmarshal([]byte(b), &r)
	path := r.URL[strings.Index(r.URL, "/login"):]
	_, page, h := call(t, s, "GET", path, "", nil)
	_, half, _ := strings.Cut(page, `name="half" content="`)
	half, _, _ = strings.Cut(half, `"`)
	ck := h.Get("Set-Cookie")
	if !strings.Contains(ck, "HttpOnly") || !strings.Contains(ck, "SameSite=Strict") {
		t.Fatal("cookie not protected:", ck)
	}
	ck = strings.Split(ck, ";")[0]
	if _, _, h = call(t, s, "GET", path, "", nil); h.Get("Set-Cookie") != "" {
		t.Error("login code works twice")
	}
	if l, err := s.n.St.Audit(byGUI, 10, 0); err != nil || len(l) != 1 || l[0].Action != "login" || l[0].Result != "ok" {
		t.Error("the login is not in the audit log, or a guess is as well:", l, err)
	}
	if len(half) != 64 {
		t.Fatal("no second half:", page)
	}
	in := hd{"Cookie": ck, "X-Dwaalspoor": half}
	if c, _, _ := call(t, s, "GET", "/api/status", "", in); c != 200 {
		t.Error("login refused", c)
	}
	// Every port of this computer gets the cookie. Alone it is worth nothing.
	for _, h := range []hd{{"Cookie": ck}, {"Cookie": ck, "X-Dwaalspoor": "1"}, {"X-Dwaalspoor": half}} {
		if c, _, _ := call(t, s, "GET", "/api/status", "", h); c != 401 {
			t.Error("half a login is enough", c)
		}
	}
	if c, b, _ := call(t, s, "POST", "/api/config", `{"key":"storage.keep_days","value":"3"}`, in); c != 200 || !strings.Contains(b, `"restart":false`) {
		t.Error("GUI cannot change settings", c, b)
	}
	call(t, s, "POST", "/api/logout", "", in)
	if c, _, _ := call(t, s, "GET", "/api/status", "", in); c != 401 {
		t.Error("still logged in", c)
	}
	if _, _, h := call(t, s, "GET", "/", "", nil); !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("no CSP")
	}
	// The control port itself can never become a service.
	_, port, _ := strings.Cut(s.Addr(), ":")
	s.n.Cfg.Control.Listen = "127.0.0.1:" + port
	if c, _, _ := call(t, s, "POST", "/api/services", `{"name":"x","port":80,"target":"localhost:`+port+`"}`, auth); c == 200 {
		t.Error("control port was exposed")
	}
}

// The server proves that it knows a token, without giving anything away.
func TestProof(t *testing.T) {
	s, admin, agent := start(t)
	nonce := strings.Repeat("ab", 32)
	for _, tok := range []string{admin, agent} {
		id, want := Proof(tok, nonce)
		if c, b, _ := call(t, s, "GET", "/api/proof?id="+id+"&nonce="+nonce, "", nil); c != 200 || b != want {
			t.Error(c, b)
		}
	}
	id, _ := Proof(newSecret(), nonce)
	for _, q := range []string{"id=" + id + "&nonce=" + nonce, "id=&nonce=" + nonce, "id=" + id, ""} {
		if c, _, _ := call(t, s, "GET", "/api/proof?"+q, "", nil); c == 200 {
			t.Error("a proof for", q)
		}
	}
}

// Who revokes the standard token of agents does not want it back after a restart.
func TestRevokeDefault(t *testing.T) {
	s, admin, agent := start(t)
	auth := hd{"Authorization": "Bearer " + admin}
	works := func(tok string) bool {
		c, _, _ := call(t, s, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, hd{"Authorization": "Bearer " + tok})
		return c == 200
	}
	again := func() {
		s.Close()
		x, err := Serve(s.n, s.dir, func(bool) {}, s)
		if err != nil {
			t.Fatal(err)
		}
		s = x
		t.Cleanup(x.Close)
	}
	if again(); !works(agent) {
		t.Fatal("the token does not work")
	}
	if c, b, _ := call(t, s, "DELETE", "/api/tokens/default", "", auth); c != 200 || works(agent) {
		t.Fatal(c, b)
	}
	if again(); works(agent) {
		t.Fatal("a revoked token works again")
	}
	if _, err := os.Stat(filepath.Join(s.dir, AgentFile)); err == nil {
		t.Error("the file is still there")
	}
	c, b, _ := call(t, s, "POST", "/api/tokens", `{"name":"default"}`, auth)
	var r struct{ Token string }
	if json.Unmarshal([]byte(b), &r); c != 200 || !works(r.Token) {
		t.Fatal("no way back", c, b)
	}
	if again(); !works(r.Token) {
		t.Fatal("the new token is gone after a restart")
	}
}

func TestAgentLimits(t *testing.T) {
	s, _, agent := start(t)
	h := hd{"Authorization": "Bearer " + agent}
	ask := func(method, params string) string {
		_, b, _ := call(t, s, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`, h)
		return b
	}
	l := ask("tools/list", "{}")
	if !strings.Contains(l, `"name":"status"`) || strings.Contains(l, `"name":"fetch"`) || strings.Contains(l, `"name":"ping"`) {
		t.Fatal("tool list ignores the scopes:", l)
	}
	if b := ask("tools/call", `{"name":"fetch","arguments":{"url":"http://x.dwaalspoor/"}}`); !strings.Contains(b, "no permission") {
		t.Fatal(b)
	}
	if b := ask("tools/call", `{"name":"status"}`); !strings.Contains(b, "structuredContent") || strings.Contains(b, s.n.Status().Router) || !strings.Contains(b, s.n.Status().Address) {
		t.Fatal(b)
	}
	bad := map[string]string{
		"exposes a machine on the LAN":  `{"name":"service_add","arguments":{"name":"nas","port":80,"target":"192.168.1.10:80","allow":["marty"]}}`,
		"exposes to everyone":           `{"name":"service_add","arguments":{"name":"web","port":80,"target":"127.0.0.1:80","allow":[]}}`,
		"exposes the control port":      `{"name":"service_add","arguments":{"name":"ctl","port":80,"target":"` + s.n.Cfg.Socks.Listen + `","allow":["marty"]}}`,
		"removes a service of the user": `{"name":"service_remove","arguments":{"name":"web"}}`,
		"sends unknown arguments":       `{"name":"service_add","arguments":{"evil":1}}`,
	}
	for what, p := range bad {
		if b := ask("tools/call", p); !strings.Contains(b, `"isError":true`) {
			t.Errorf("agent %s: %s", what, b)
		}
	}
	if b := ask("tools/call", `{"name":"service_add","arguments":{"name":"web","port":8080,"target":"127.0.0.1:80","allow":["marty.dwaalspoor"]}}`); !strings.Contains(b, `\"exposed\":true`) {
		t.Error("valid request refused:", b)
	}
	if b := ask("tools/call", `{"name":"service_add","arguments":{"name":"web","port":8081,"target":"127.0.0.1:81","allow":["marty.dwaalspoor"]}}`); !strings.Contains(b, `"isError":true`) {
		t.Error("an agent replaced a service:", b)
	}
	if l, _ := s.n.St.Audit("", 9, 0); len(l) != 3 || l[0].Action != "service_add" || l[0].Who != "agent:default" || l[0].Result != "ok" || l[1].Result != "failed" || l[2].Action != "denied" {
		t.Error("audit log", l)
	}
	if sv := s.n.Services(); len(sv) != 1 || sv[0].Name != "agent-web" {
		t.Error("service list", sv)
	}
	if b := ask("initialize", `{"protocolVersion":"2025-06-18"}`); !strings.Contains(b, `"protocolVersion":"2025-06-18"`) {
		t.Error(b)
	}
	if b := ask("tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"1999-01-01"}}`); !strings.Contains(b, "-32022") {
		t.Error(b)
	}
}

// The port check tells an agent everything it needs to help, and no address.
func TestPortReport(t *testing.T) {
	p := node.PortInfo{Port: 23456, Open: 23456, UPnP: true, Forward: true, Local: "192.168.1.23", LocalWas: "192.168.1.99", Public: "203.0.113.7", IPv6: "2001:db8::7", Family: "auto", Firewall: "sudo ufw allow 23456/udp"}
	b, _ := json.Marshal(portReport(p, &node.PortCheck{Asked: 3, Yes: 1}))
	for _, a := range []string{p.Local, p.LocalWas, p.Public, p.IPv6} {
		if strings.Contains(string(b), a) {
			t.Error("an address leaks to agents:", a)
		}
	}
	for _, w := range []string{`"open":false`, `"nodes_got_through":1`, `UDP port 23456`, `changed since the last good check`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("%s is missing in %s", w, b)
		}
	}
	if b, _ := json.Marshal(portReport(p, &node.PortCheck{Asked: 3, Yes: 3, OK: true})); !strings.Contains(string(b), `"open":true`) || !strings.Contains(string(b), `"advice":[]`) {
		t.Error(string(b))
	}

	s, _, agent := start(t)
	s.n.Cfg.MCP.Scopes = []string{"status", "diagnostics"}
	_, r, _ := call(t, s, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"port_check"}}`, hd{"Authorization": "Bearer " + agent})
	if !strings.Contains(r, `"isError":true`) || !strings.Contains(r, "client only") {
		t.Error("a client needs no open port:", r)
	}
}

// With "manage" an agent may do nearly everything, and every action leaves a line.
func TestAgentManages(t *testing.T) {
	s, admin, agent := start(t)
	s.n.Cfg.MCP.Scopes = []string{"status", "manage"}
	left := make(chan bool, 2)
	s.stop = func(restart bool) { left <- restart }
	use := func(name, args string) (bool, string) {
		t.Helper()
		_, b, _ := call(t, s, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`, hd{"Authorization": "Bearer " + agent})
		return strings.Contains(b, `"isError":false`), b
	}
	last := func() store.AuditRow {
		l, err := s.n.St.Audit("", 1, 0)
		if err != nil || len(l) == 0 {
			t.Fatal("empty audit log", err)
		}
		return l[0]
	}
	hash := s.n.Status().ClientAddress
	for _, c := range []struct{ name, args, action string }{
		{"setting_change", `{"key":"participate.bandwidth_mbit","value":"7"}`, "setting"},
		{"setting_change", `{"key":"tunnels.count","value":"3"}`, "setting"},
		{"service_add", `{"name":"nas","port":80,"target":"192.168.1.20:80","allow":[]}`, "service_add"},
		{"service_remove", `{"name":"nas"}`, "service_remove"},
		{"name_add", `{"name":"friend","hash":"` + hash + `"}`, "name_add"},
		{"name_remove", `{"name":"friend.dwaalspoor"}`, "name_remove"},
		{"restart", `{}`, "restart"},
		{"stop", `{}`, "stop"},
	} {
		if ok, b := use(c.name, c.args); !ok {
			t.Fatal(c.name, b)
		}
		if r := last(); r.Action != c.action || r.Who != "agent:default" || r.Result != "ok" {
			t.Fatal(c.name, "is not in the audit log", r)
		}
	}
	if a, b := <-left, <-left; a == b { // both timers run at the same time, so in any order
		t.Error("restart and stop are mixed up")
	}
	if st := s.n.Status(); !st.NeedRestart || s.n.Cfg.Participate.Bandwidth != 7 || s.n.Changed()["tunnels.count"] != "2" {
		t.Error("settings", st.NeedRestart, s.n.Changed())
	}
	// A service must not wipe a setting that waits for a restart.
	if c, _ := config.Load(s.dir); c.Tunnels.Count != 3 {
		t.Error("the changed setting got lost:", c.Tunnels.Count)
	}

	// What it may never do.
	for _, a := range []string{`{"key":"network.min_nodes","value":"1"}`, `{"key":"network.seeds","value":""}`, `{"key":"tunnels.outbound_hops","value":"0"}`, `{"key":"exit.enabled","value":"true"}`, `{"key":"vpn.dns_upstream","value":"6.6.6.6:53"}`,
		`{"key":"mcp.scopes","value":"status,fetch,manage"}`, `{"key":"storage.audit_days","value":"1"}`, `{"key":"control.listen","value":"127.0.0.1:1"}`, `{"key":"network.psk","value":"mine-now"}`} {
		if ok, b := use("setting_change", a); ok {
			t.Error("agent changed", a, b)
		}
		if r := last(); r.Result != "failed" || r.Level != risky || strings.Contains(string(r.Detail), "mine-now") {
			t.Error("the attempt is not recorded well", r, string(r.Detail))
		}
	}
	for _, x := range []string{"backup", "restore", "token_add", "tokens"} {
		if ok, _ := use(x, `{}`); ok {
			t.Error("agent can use", x)
		}
	}
	s.setSetting(byCLI, "network.psk", "very-secret-psk")
	ok, b := use("settings", `{}`)
	if !ok || strings.Contains(b, "very-secret-psk") || !strings.Contains(b, `\"locked\":true`) {
		t.Error("settings", b)
	}
	if _, b := use("audit_log", `{}`); strings.Contains(b, "very-secret-psk") || !strings.Contains(b, "owner:cli") {
		t.Error("audit log", b)
	}

	// Undo, by the owner in the GUI or CLI.
	auth := hd{"Authorization": "Bearer " + admin}
	undo := func(action string) {
		t.Helper()
		l, _ := s.n.St.Audit("agent:", 100, 0)
		for _, r := range l {
			if r.Action == action && r.Result == "ok" {
				if c, b, _ := call(t, s, "POST", fmt.Sprintf("/api/audit/%d/undo", r.ID), "", auth); c != 200 {
					t.Error("undo", action, b)
				}
				return
			}
		}
		t.Error("nothing to undo for", action)
	}
	undo("setting") // tunnels.count, back to what we run with
	if s.n.Changed()["tunnels.count"] != "" {
		t.Error("undo leaves the setting changed", s.n.Changed())
	}
	undo("service_remove")
	if l := s.n.Services(); len(l) != 1 || l[0].Target != "192.168.1.20:80" {
		t.Error("service is not back", l)
	}
	undo("service_add")
	if len(s.n.Services()) != 0 {
		t.Error("service is still there")
	}
	undo("name_remove")
	if s.known("friend")+".dwaalspoor" != hash {
		t.Error("name is not back")
	}
	if c, _, _ := call(t, s, "POST", "/api/audit/1/undo", "", hd{"Authorization": "Bearer " + agent}); c != 401 {
		t.Error("agent token on the admin API", c)
	}
	if n, bad := s.n.CheckAudit(); bad != "" || n < 20 {
		t.Error("chain", n, bad)
	}

	// Many actions in a short time stop by themselves.
	n := 0
	for range 60 {
		if ok, _ := use("setting_change", `{"key":"participate.bandwidth_mbit","value":"7"}`); ok {
			n++
		}
	}
	if n > 30 {
		t.Error("no limit on actions:", n)
	}
}

func TestBackupDoor(t *testing.T) {
	s, admin, _ := start(t)
	auth := hd{"Authorization": "Bearer " + admin}
	pass := "correct horse battery"
	c, b, _ := call(t, s, "POST", "/api/backup", `{"passphrase":"`+pass+`"}`, auth)
	var f struct{ Name, Data string }
	if json.Unmarshal([]byte(b), &f); c != 200 || !strings.HasSuffix(f.Name, ".backup") || s.n.Integrity().Backup == 0 {
		t.Fatal(c, b)
	}
	if c, b, _ := call(t, s, "POST", "/api/restore", `{"passphrase":"wrong","data":"`+f.Data+`"}`, hd{"Authorization": "Bearer " + admin, "Accept-Language": "en"}); c == 200 || !strings.Contains(b, "passphrase") {
		t.Fatal(c, b)
	}
	c, b, _ = call(t, s, "POST", "/api/restore", `{"passphrase":"`+pass+`","data":"`+f.Data+`"}`, auth)
	if c != 200 || !strings.Contains(b, s.n.Status().Address) || s.n.Status().NeedRestart {
		t.Fatal("looking changes nothing", c, b)
	}
	if c, b, _ := call(t, s, "POST", "/api/restore", `{"passphrase":"`+pass+`","data":"`+f.Data+`","apply":true}`, auth); c != 200 || !s.n.Status().NeedRestart {
		t.Fatal(c, b)
	}
	l, _ := s.n.St.Audit("", 9, 0)
	if len(l) != 2 || l[0].Action != "restore" || l[1].Action != "backup" || strings.Contains(string(l[0].Detail)+string(l[1].Detail), pass) {
		t.Fatal(l)
	}
}

// An agent may switch the tunnel and test it, but never learns an address.
func TestAgentVPN(t *testing.T) {
	s, _, agent := start(t)
	s.n.Cfg.MCP.Scopes = []string{"status", "diagnostics", "manage"}
	left := make(chan bool, 2)
	s.stop = func(restart bool) { left <- restart }
	use := func(name, args string) string {
		t.Helper()
		_, b, _ := call(t, s, "POST", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`, hd{"Authorization": "Bearer " + agent})
		return b
	}
	b, _ := json.Marshal(leakReport(&node.Leak{Mode: "full", Verdict: "leak", DNS: "outside",
		IPv4: node.LeakSide{State: "same", Seen: "203.0.113.7", Real: "203.0.113.7"}, IPv6: node.LeakSide{State: "hidden", Seen: "2001:db8::1", Real: "2001:db8::2"}}))
	if x := string(b); strings.Contains(x, "203.0.113") || strings.Contains(x, "db8") || !strings.Contains(x, `"verdict":"leak"`) {
		t.Error("leak report for agents:", x)
	}
	if b := use("exits", `{}`); !strings.Contains(b, `"isError":false`) {
		t.Error(b)
	}
	// Another exit needs no restart, and is in the audit log.
	hash := s.n.Status().ClientAddress
	if b := use("vpn_mode", `{"exit":"`+hash+`"}`); !strings.Contains(b, `"isError":false`) || s.n.Cfg.VPN.Exit != hash {
		t.Error("exit", b, s.n.Cfg.VPN.Exit)
	}
	if l, _ := s.n.St.Audit("", 1, 0); len(l) != 1 || l[0].Action != "setting" || l[0].Who != "agent:default" || l[0].Level != risky {
		t.Error("audit", l)
	}
	if b := use("vpn_mode", `{"mode":"sideways"}`); strings.Contains(b, `"isError":false`) {
		t.Error(b)
	}
	if len(left) != 0 {
		t.Error("restarted without a reason")
	}
	// Without the right to manage, the tool does not exist.
	s.n.Cfg.MCP.Scopes = []string{"status"}
	if b := use("vpn_mode", `{"exit":"auto"}`); !strings.Contains(b, "no permission") || s.n.Cfg.VPN.Exit != hash {
		t.Error(b)
	}
}
