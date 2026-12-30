// Package control is the local API of a node. The CLI, the GUI and AI agents
// all go through this one door, and it only opens on the loopback address.
//
// Who may do what:
//
//	admin token   file admin.token in the data directory: everything
//	GUI session   cookie, obtained with a code that works once for one minute
//	agent token   MCP only, limited to its scopes
package control

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"dwaalspoor-vpn/internal/backup"
	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/i18n"
	"dwaalspoor-vpn/internal/ident"
	"dwaalspoor-vpn/internal/limit"
	"dwaalspoor-vpn/internal/node"
	"dwaalspoor-vpn/internal/tunnel"
)

//go:embed ui
var ui embed.FS

const (
	AdminFile = "admin.token"
	AgentFile = "agent.token"
	revoked   = "agent-revoked" // in the database: the owner does not want the default token
)

type Server struct {
	n     *node.Node
	dir   string
	admin [32]byte
	http  *http.Server
	host  string

	mu       sync.Mutex
	codes    map[string]code
	sessions map[[32]byte]session
	tokens   []Token
	limits   [3]*limit.Keyed[string] // for every agent, by kind of tool: nobody can bury one line in the audit log under thousands of others
	stop     func(restart bool)
}

// session is somebody who is logged in to the GUI. A browser sends a cookie to
// every port of this computer, also to a program of somebody else. So the page
// has a second half, that the browser keeps for this port only.
type session struct {
	at   time.Time
	half [32]byte
}

type code struct {
	at  time.Time
	uid *int // who may use it, when we know that
}

// Token is the stored half of an agent token: only its hash is kept.
type Token struct {
	Name    string    `json:"name"`
	Hash    string    `json:"hash"`
	Scopes  []string  `json:"scopes"`
	Created time.Time `json:"created"`
}

func sum(s string) [32]byte { return sha256.Sum256([]byte("dwaalspoor token " + s)) }

func newSecret() string { return hex.EncodeToString(cryptox.Random(32)) }

// tokenFile reads a token, or creates it readable for the owner only.
func tokenFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err == nil && len(strings.TrimSpace(string(b))) == 64 {
		return strings.TrimSpace(string(b)), nil
	}
	s := newSecret()
	return s, os.WriteFile(path, []byte(s+"\n"), 0o600)
}

// Serve opens the control server. old is the one from before a restart, or nil:
// whoever was logged in stays logged in.
func Serve(n *node.Node, dir string, stop func(restart bool), old *Server) (*Server, error) {
	s := &Server{n: n, dir: dir, codes: map[string]code{}, sessions: map[[32]byte]session{},
		limits: [3]*limit.Keyed[string]{reads: limit.NewKeyed[string](3, 30, 1000), reaches: limit.NewKeyed[string](0.5, 30, 1000), writes: limit.NewKeyed[string](0.2, 30, 1000)}, stop: stop}
	if old != nil {
		old.mu.Lock()
		s.sessions = maps.Clone(old.sessions)
		old.mu.Unlock()
	}
	t, err := tokenFile(filepath.Join(dir, AdminFile))
	if err != nil {
		return nil, err
	}
	s.admin = sum(t)
	if b, ok := n.St.Get("tokens"); ok {
		json.Unmarshal(b, &s.tokens)
	}
	// The default agent token lets "dwaalspoor-vpn mcp" work without setup. It
	// is a different secret than the admin token, so an agent never holds that.
	if _, no := n.St.Get(revoked); !no {
		at, err := tokenFile(filepath.Join(dir, AgentFile))
		if err != nil {
			return nil, err
		}
		h := sum(at)
		if hs := hex.EncodeToString(h[:]); !slices.ContainsFunc(s.tokens, func(t Token) bool { return t.Hash == hs }) {
			n.Log.Info("mcp", "agent.token gives agents on this computer access, with the rights in mcp.scopes")
			s.tokens = slices.DeleteFunc(s.tokens, func(t Token) bool { return t.Name == "default" })
			s.tokens = append(s.tokens, Token{"default", hs, config.Scopes, time.Now()})
			s.saveTokens()
		}
	}
	for i := range s.tokens { // for this one only mcp.scopes counts, also when a new version adds a scope
		if s.tokens[i].Name == "default" {
			s.tokens[i].Scopes = config.Scopes
		}
	}
	l, err := net.Listen("tcp", n.Cfg.Control.Listen)
	if err != nil {
		return nil, err
	}
	s.host = l.Addr().String()
	s.http = &http.Server{Handler: s.guard(s.routes()), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 90 * time.Second, MaxHeaderBytes: 16 << 10}
	go s.http.Serve(l)
	return s, nil
}

func (s *Server) Addr() string { return s.host }

func (s *Server) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	s.http.Shutdown(ctx)
}

func (s *Server) saveTokens() {
	b, _ := json.Marshal(s.tokens)
	s.n.St.Put("tokens", b)
}

// guard protects against web pages that try to talk to us through the browser
// of the user: DNS rebinding (Host) and cross-site requests (Origin).
func (s *Server) guard(h http.Handler) http.Handler {
	_, port, _ := net.SplitHostPort(s.host)
	ok := func(host string) bool {
		return host == s.host || host == "localhost:"+port || host == "127.0.0.1:"+port
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok(r.Host) {
			http.Error(w, "wrong host", http.StatusMisdirectedRequest)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			if u, err := url.Parse(o); err != nil || !ok(u.Host) || u.Scheme != "http" {
				http.Error(w, "wrong origin", http.StatusForbidden)
				return
			}
		}
		if f := r.Header.Get("Sec-Fetch-Site"); f == "cross-site" && r.URL.Path != "/login" {
			http.Error(w, "cross-site request", http.StatusForbidden)
			return
		}
		x := w.Header()
		x.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
		x.Set("X-Content-Type-Options", "nosniff")
		x.Set("Referrer-Policy", "no-referrer")
		x.Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// owner names the door that the owner came through, for the audit log.
func owner(r *http.Request) string {
	if r.Header.Get("Authorization") != "" {
		return byCLI
	}
	return byGUI
}

// authorized accepts the admin token or a GUI session.
func (s *Server) authorized(r *http.Request) bool {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		h := sum(t)
		return cryptox.Equal(h[:], s.admin[:])
	}
	c, err := r.Cookie(s.cookie())
	if err != nil {
		return false
	}
	// A cookie alone is not enough. Another page cannot set this header without our
	// permission, and does not know what is in it.
	h, half := sum(c.Value), sum(r.Header.Get("X-Dwaalspoor"))
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.sessions[h]
	if ok && time.Since(t.at) >= 12*time.Hour {
		delete(s.sessions, h)
		return false
	}
	return ok && cryptox.Equal(half[:], t.half[:])
}

// cookie has the port in its name: two nodes on one computer must not log each
// other out.
func (s *Server) cookie() string {
	_, port, _ := net.SplitHostPort(s.host)
	return "dwaalspoor-" + port
}

// webkit is Safari and its family. Before version 27 it throws a Secure cookie away
// here, because we have no https. Others know that 127.0.0.1 never leaves the computer.
func webkit(agent string) bool {
	return strings.Contains(agent, "Safari/") && !strings.Contains(agent, "Chrom")
}

// proof shows that we know a token, to somebody who knows it too. See Proof.
func proof(key [32]byte, nonce string) string {
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte("dwaalspoor node " + nonce))
	return hex.EncodeToString(m.Sum(nil))
}

// Proof is the answer that a client expects before it sends a token. When the node
// is not running, any program of any user can listen on our port, and it would only
// have to wait for the next command to get the token. id tells which token it is
// about, and is of no use to anybody who does not have it.
func Proof(token, nonce string) (id, answer string) {
	k := sum(token)
	return hex.EncodeToString(k[:8]), proof(k, nonce)
}

func (s *Server) prove(w http.ResponseWriter, r *http.Request) {
	id, nonce := r.URL.Query().Get("id"), r.URL.Query().Get("nonce")
	if len(id) != 16 || len(nonce) != 64 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	keys := []string{hex.EncodeToString(s.admin[:])}
	for _, t := range s.tokens {
		keys = append(keys, t.Hash)
	}
	s.mu.Unlock()
	for _, k := range keys {
		if b, err := hex.DecodeString(k); err == nil && len(b) == 32 && strings.HasPrefix(k, id) {
			io.WriteString(w, proof([32]byte(b), nonce))
			return
		}
	}
	http.Error(w, "unknown token", http.StatusNotFound)
}

func reply(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if v == nil {
		v = map[string]bool{"ok": true}
	}
	json.NewEncoder(w).Encode(v)
}

// lang is the language for this request: the setting, or else what the browser
// or the CLI asks for.
func (s *Server) lang(r *http.Request) string {
	if set, a := s.n.Cfg.Node.Language, r.Header.Get("Accept-Language"); set == "auto" && a != "" {
		return i18n.Detect(a)
	} else {
		return i18n.Detect(set)
	}
}

func body(r *http.Request, v any) error { return bigBody(r, v, 64<<10) }

func bigBody(r *http.Request, v any, limit int64) error {
	d := json.NewDecoder(io.LimitReader(r.Body, limit))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func (s *Server) routes() http.Handler {
	m := http.NewServeMux()
	api := func(p string, f func(r *http.Request) (any, error)) {
		m.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			if !s.authorized(r) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, `{"error":"unauthorized"}`)
				return
			}
			v, err := f(r)
			var few *tunnel.TooFewError
			if errors.As(err, &few) {
				key := map[bool]string{false: "problem.few_nodes", true: "problem.few_networks"}[few.Networks]
				err = fmt.Errorf(i18n.Table(s.lang(r))[key], few.Have, few.Need)
			} else if err != nil {
				err = errors.New(i18n.Error(s.lang(r), err.Error()))
			}
			reply(w, v, err)
		})
	}
	n := s.n
	num := func(r *http.Request, k string, def int64) int64 {
		if v, err := strconv.ParseInt(r.URL.Query().Get(k), 10, 64); err == nil {
			return v
		}
		return def
	}
	numInt := func(r *http.Request, k string, def, lo, hi int) int {
		v, err := strconv.Atoi(r.URL.Query().Get(k))
		if err != nil {
			return def
		}
		return min(max(v, lo), hi)
	}
	api("GET /api/status", func(r *http.Request) (any, error) { return n.Status(), nil })
	api("GET /api/peers", func(r *http.Request) (any, error) { return n.Peers(), nil })
	api("GET /api/metrics", func(r *http.Request) (any, error) {
		span := min(max(num(r, "seconds", 900), 60), 400*86400)
		return n.St.Metrics(time.Now().Unix()-span, numInt(r, "points", 240, 10, 1000))
	})
	api("GET /api/logs", func(r *http.Request) (any, error) {
		return n.St.Logs(numInt(r, "level", 1, 0, 3), numInt(r, "limit", 100, 1, 1000), num(r, "before", 0))
	})
	api("GET /api/services", func(r *http.Request) (any, error) { return n.Services(), nil })
	api("POST /api/services", func(r *http.Request) (any, error) {
		var c config.Service
		if err := body(r, &c); err != nil {
			return nil, err
		}
		return nil, s.addService(owner(r), c)
	})
	api("DELETE /api/services/{name}", func(r *http.Request) (any, error) { return nil, s.removeService(owner(r), r.PathValue("name")) })
	api("GET /api/names", func(r *http.Request) (any, error) { return n.St.Book() })
	api("POST /api/names", func(r *http.Request) (any, error) {
		var c struct{ Name, Hash string }
		if err := body(r, &c); err != nil {
			return nil, err
		}
		return nil, s.addName(owner(r), c.Name, c.Hash)
	})
	api("DELETE /api/names/{name}", func(r *http.Request) (any, error) { return nil, s.removeName(owner(r), r.PathValue("name")) })
	api("GET /api/config", func(r *http.Request) (any, error) { return n.ConfigOnDisk() })
	api("POST /api/config", func(r *http.Request) (any, error) {
		var c struct{ Key, Value string }
		if err := body(r, &c); err != nil {
			return nil, err
		}
		_, restart, err := s.setSetting(owner(r), c.Key, c.Value)
		return map[string]bool{"restart": restart}, err
	})
	type target struct {
		Target string
		Count  int
	}
	api("POST /api/mode", func(r *http.Request) (any, error) {
		var c struct{ Mode, Exit string }
		if err := body(r, &c); err != nil {
			return nil, err
		}
		restart, err := s.setMode(owner(r), c.Mode, c.Exit)
		return map[string]bool{"restart": restart}, err
	})
	api("GET /api/exits", func(r *http.Request) (any, error) { return n.Exits(), nil })
	api("POST /api/leaktest", func(r *http.Request) (any, error) { return n.LeakTest(r.Context()) })
	api("GET /api/gateway", func(r *http.Request) (any, error) { return n.GatewayInfo(), nil })
	api("GET /api/port", func(r *http.Request) (any, error) { return n.PortInfo(), nil })
	api("POST /api/port/check", func(r *http.Request) (any, error) { return n.CheckPort(r.Context()) })
	api("POST /api/ping", func(r *http.Request) (any, error) {
		var c target
		if err := body(r, &c); err != nil {
			return nil, err
		}
		return n.Ping(r.Context(), c.Target, c.Count)
	})
	api("POST /api/trace", func(r *http.Request) (any, error) {
		var c target
		if err := body(r, &c); err != nil {
			return nil, err
		}
		return n.Trace(r.Context(), c.Target)
	})
	api("POST /api/resolve", func(r *http.Request) (any, error) {
		var c target
		if err := body(r, &c); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		return n.ResolveInfo(ctx, c.Target)
	})
	api("GET /api/tokens", func(r *http.Request) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		out := []map[string]any{}
		for _, t := range s.tokens {
			out = append(out, map[string]any{"name": t.Name, "scopes": t.Scopes, "created": t.Created})
		}
		return out, nil
	})
	api("POST /api/tokens", func(r *http.Request) (any, error) {
		var c struct {
			Name   string
			Scopes []string
		}
		if err := body(r, &c); err != nil {
			return nil, err
		}
		_, gone := n.St.Get(revoked)
		if c.Name == "" || c.Name == "default" && !gone || len(c.Name) > 40 {
			return nil, errors.New("give the token a name")
		}
		for _, x := range c.Scopes {
			if !config.ValidScope(x) {
				return nil, errors.New("unknown scope " + strconv.Quote(x))
			}
		}
		t := newSecret()
		h := sum(t)
		return map[string]string{"token": t}, s.act(risky, owner(r), "token_add", map[string]any{"name": c.Name, "scopes": c.Scopes}, func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			if slices.ContainsFunc(s.tokens, func(t Token) bool { return t.Name == c.Name }) {
				return errors.New("there is already a token with this name")
			}
			if c.Name == "default" { // the owner changed their mind
				if err := os.WriteFile(filepath.Join(s.dir, AgentFile), []byte(t+"\n"), 0o600); err != nil {
					return err
				}
				if err := n.St.Swap([]string{revoked}, nil, nil); err != nil {
					return err
				}
				c.Scopes = config.Scopes
			}
			s.tokens = append(s.tokens, Token{c.Name, hex.EncodeToString(h[:]), c.Scopes, time.Now()})
			s.saveTokens()
			return nil
		})
	})
	api("DELETE /api/tokens/{name}", func(r *http.Request) (any, error) {
		return nil, s.act(normal, owner(r), "token_remove", map[string]any{"name": r.PathValue("name")}, func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			k := len(s.tokens)
			s.tokens = slices.DeleteFunc(s.tokens, func(t Token) bool { return t.Name == r.PathValue("name") })
			if k == len(s.tokens) {
				return errors.New("no such token")
			}
			if r.PathValue("name") == "default" { // or the next start would make it again
				if err := n.St.Put(revoked, []byte{1}); err != nil {
					return err
				}
				os.Remove(filepath.Join(s.dir, AgentFile))
			}
			s.saveTokens()
			return nil
		})
	})
	api("POST /api/stop", func(r *http.Request) (any, error) { return nil, s.leave(owner(r), false) })
	api("POST /api/restart", func(r *http.Request) (any, error) { return nil, s.leave(owner(r), true) })
	api("GET /api/integrity", func(r *http.Request) (any, error) { return n.Integrity(), nil })
	api("GET /api/audit", func(r *http.Request) (any, error) {
		l, err := s.auditPage(r.URL.Query().Get("who"), numInt(r, "limit", 50, 1, 1000), num(r, "before", 0))
		for i := range l {
			l[i].Error = i18n.Error(s.lang(r), l[i].Error)
		}
		return l, err
	})
	api("POST /api/audit/check", func(r *http.Request) (any, error) {
		rows, bad := n.CheckAudit()
		return map[string]any{"rows": rows, "error": bad}, nil
	})
	api("POST /api/audit/{id}/undo", func(r *http.Request) (any, error) {
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		return nil, s.undo(owner(r), id)
	})
	type sealed struct {
		Passphrase, Data string
		Apply            bool
	}
	api("POST /api/backup", func(r *http.Request) (any, error) {
		var c sealed
		if err := body(r, &c); err != nil {
			return nil, err
		}
		return s.backup(owner(r), c.Passphrase)
	})
	api("POST /api/restore", func(r *http.Request) (any, error) {
		var c sealed
		if err := bigBody(r, &c, 2*backup.MaxSize); err != nil {
			return nil, err
		}
		return s.restore(owner(r), c.Passphrase, c.Data, c.Apply)
	})
	api("POST /api/restore/undo", func(r *http.Request) (any, error) { return nil, s.undoRestore(owner(r)) })
	api("POST /api/login-code", func(r *http.Request) (any, error) {
		if r.Header.Get("Authorization") == "" {
			return nil, errors.New("admin token needed")
		}
		var who struct{ UID *int }
		if r.ContentLength > 0 {
			if err := body(r, &who); err != nil {
				return nil, err
			}
		}
		c := newSecret()
		s.mu.Lock()
		for k, x := range s.codes {
			if time.Since(x.at) > time.Minute {
				delete(s.codes, k)
			}
		}
		s.codes[c] = code{time.Now(), who.UID}
		s.mu.Unlock()
		return map[string]string{"url": "http://" + s.host + "/login?code=" + c}, nil
	})
	m.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		c, half := r.URL.Query().Get("code"), ""
		s.mu.Lock()
		x, ok := s.codes[c]
		s.mu.Unlock()
		// The code is on the command line of the browser, and there every user of this
		// computer can read it. So it only works for the user it was made for.
		if ok && x.uid != nil && !sameUser(r.RemoteAddr, s.host, *x.uid) {
			n.Log.Warn("gui", "another user of this computer tried to log in with the code of the owner")
			n.St.Audited(1, byGUI, "login", struct{}{}, func() error { return errors.New("the code of the owner, used by another user of this computer") })
			http.Error(w, "this code is for another user", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		x, ok = s.codes[c]
		delete(s.codes, c)
		if ok && time.Since(x.at) < time.Minute {
			v := newSecret()
			half = newSecret()
			s.sessions[sum(v)] = session{time.Now(), sum(half)}
			http.SetCookie(w, &http.Cookie{Name: s.cookie(), Value: v, Path: "/", Secure: !webkit(r.UserAgent()), HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 12 * 3600})
		}
		s.mu.Unlock()
		if half != "" {
			n.St.Audited(1, byGUI, "login", struct{}{}, func() error { return nil })
		}
		// No redirect: the cookie is SameSite=Strict and we may come from another
		// program. A small page of our own continues, without the code in the URL.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<!doctype html><meta charset="utf-8"><meta name="half" content="`+half+`"><title>dwaalspoor</title><script src="/theme.js"></script>`)
	})
	api("POST /api/logout", func(r *http.Request) (any, error) {
		if c, err := r.Cookie(s.cookie()); err == nil {
			s.mu.Lock()
			delete(s.sessions, sum(c.Value))
			s.mu.Unlock()
		}
		return nil, nil
	})
	m.HandleFunc("GET /api/proof", s.prove)
	m.HandleFunc("GET /api/i18n", func(w http.ResponseWriter, r *http.Request) {
		l := s.lang(r)
		reply(w, map[string]any{"lang": l, "languages": i18n.Languages, "text": i18n.Table(l)}, nil)
	})
	m.HandleFunc("/mcp", s.mcp)
	// For browsers, on computers where nothing may be installed: only names of
	// our own go to the proxy, everything else goes where it always went.
	m.HandleFunc("GET /proxy.pac", func(w http.ResponseWriter, r *http.Request) {
		if !n.Cfg.Socks.Enabled {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		fmt.Fprintf(w, "function FindProxyForURL(url, host) {\n  return dnsDomainIs(host, \".%s\") ? \"SOCKS5 %s\" : \"DIRECT\";\n}\n", ident.TLD, n.Cfg.Socks.Listen)
	})
	themes := loadThemes(s.dir, func(f string, a ...any) { n.Log.Warn("gui", f, a...) })
	css := themeCSS(themes)
	m.HandleFunc("GET /themes.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(css)
	})
	m.HandleFunc("GET /themes.json", func(w http.ResponseWriter, r *http.Request) { reply(w, themes, nil) })
	sub, _ := fs.Sub(ui, "ui")
	m.Handle("/", http.FileServerFS(sub))
	return m
}
