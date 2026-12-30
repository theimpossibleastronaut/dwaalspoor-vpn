// Package config reads, validates and writes the settings of a node.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"text/template"

	"github.com/BurntSushi/toml"

	"dwaalspoor-vpn/internal/logx"
)

type Config struct {
	Network     Network     `toml:"network"`
	Node        Node        `toml:"node"`
	Participate Participate `toml:"participate"`
	Listen      Listen      `toml:"listen"`
	Tunnels     Tunnels     `toml:"tunnels"`
	VPN         VPN         `toml:"vpn"`
	Socks       Socks       `toml:"socks"`
	Exit        Exit        `toml:"exit"`
	LAN         LAN         `toml:"lan"`
	Gateway     Gateway     `toml:"gateway"`
	Storage     Storage     `toml:"storage"`
	Control     Control     `toml:"control"`
	MCP         MCP         `toml:"mcp"`
	Dev         Dev         `toml:"dev"`
	Services    []Service   `toml:"service"`

	path string
}

type Network struct {
	ID           string   `toml:"id"`
	PSK          string   `toml:"psk"`
	Seeds        []string `toml:"seeds"`
	Reseed       string   `toml:"reseed"`
	MinNodes     int      `toml:"min_nodes"`
	LANDiscovery bool     `toml:"lan_discovery"`
	PowBits      int      `toml:"identity_pow_bits"`
}
type Node struct {
	Hostname string `toml:"hostname"`
	Language string `toml:"language"`
	LogLevel string `toml:"log_level"`
	Redact   bool   `toml:"redact_logs"`
	Publish  bool   `toml:"publish"`
	Ping     bool   `toml:"answer_ping"`
	Updates  bool   `toml:"update_check"`
}
type Participate struct {
	Enabled    bool    `toml:"enabled"`
	Bandwidth  float64 `toml:"bandwidth_mbit"`
	MaxTunnels int     `toml:"max_tunnels"`
}
type Listen struct {
	Port     int      `toml:"port"`
	Family   string   `toml:"family"`
	Bind     string   `toml:"bind"`
	UPnP     bool     `toml:"upnp"`
	Announce []string `toml:"announce"`
}
type Tunnels struct {
	InHops   int  `toml:"inbound_hops"`
	OutHops  int  `toml:"outbound_hops"`
	Count    int  `toml:"count"`
	Lifetime int  `toml:"lifetime_minutes"`
	Cover    bool `toml:"cover_traffic"`
	SameNet  bool `toml:"allow_same_network"`
}
type VPN struct {
	Adapter    string `toml:"adapter"`
	LoopPorts  []int  `toml:"loopback_ports"`
	Interface  string `toml:"interface"`
	Mode       string `toml:"mode"`
	Exit       string `toml:"exit"`
	KillSwitch bool   `toml:"kill_switch"`
	DNSUp      string `toml:"dns_upstream"`
	Identity   string `toml:"identity"`
	ManageDNS  bool   `toml:"manage_dns"`
}
type Socks struct {
	Enabled bool   `toml:"enabled"`
	Listen  string `toml:"listen"`
}
type Exit struct {
	Enabled    bool     `toml:"enabled"`
	Allow      []string `toml:"allow"`
	Hops       int      `toml:"hops"`
	BlockPorts []int    `toml:"block_ports"`
	BlockNets  []string `toml:"block_nets"`
	MaxFlows   int      `toml:"max_flows_per_client"`
}

// LAN connects the local networks of nodes that belong together.
type LAN struct {
	Share []string `toml:"share"`
	Allow []string `toml:"allow"`
	Reach []string `toml:"reach"`
}

// Gateway lets other devices on the local network use this node.
type Gateway struct {
	Enabled  bool     `toml:"enabled"`
	Networks []string `toml:"networks"`
	Trusted  bool     `toml:"trusted"`
}
type Storage struct {
	Days  int `toml:"keep_days"`
	Rows  int `toml:"keep_rows"`
	Audit int `toml:"audit_days"`
}
type Control struct {
	Listen string `toml:"listen"`
}
type MCP struct {
	Enabled bool     `toml:"enabled"`
	Scopes  []string `toml:"scopes"`
}
type Dev struct {
	AllowPrivate bool `toml:"allow_private_networks"`
}
type Service struct {
	Name          string   `toml:"name" json:"name"`
	Port          int      `toml:"port" json:"port"`
	Proto         string   `toml:"proto" json:"proto"`
	Target        string   `toml:"target" json:"target"`
	Allow         []string `toml:"allow" json:"allow"`
	ProxyProtocol bool     `toml:"proxy_protocol" json:"proxy_protocol"`
}

func Default() *Config {
	return &Config{
		Network:     Network{ID: "dwaalspoor-main", Seeds: []string{}, Reseed: DefaultReseed, MinNodes: 4, PowBits: 8},
		Node:        Node{Language: "en", LogLevel: "info", Redact: true, Publish: true, Ping: true, Updates: true},
		Participate: Participate{Enabled: true, Bandwidth: 10, MaxTunnels: 4000},
		Listen:      Listen{Port: 0, Family: "auto", Bind: "", UPnP: true, Announce: []string{}},
		Tunnels:     Tunnels{InHops: 3, OutHops: 3, Count: 2, Lifetime: 10, Cover: true},
		VPN: VPN{Adapter: "auto", LoopPorts: []int{21, 22, 25, 80, 143, 443, 587, 993, 1965, 5222, 6667, 6697, 8080, 8443}, Interface: defaultIface(), Mode: "split", Exit: "auto", KillSwitch: true,
			DNSUp: "9.9.9.9:53", Identity: "ephemeral", ManageDNS: true},
		Socks:   Socks{Enabled: true, Listen: "127.0.0.1:7650"},
		Exit:    Exit{Enabled: false, Allow: []string{}, Hops: 1, BlockPorts: []int{25, 465, 587}, BlockNets: []string{}, MaxFlows: 256},
		LAN:     LAN{Share: []string{}, Allow: []string{}, Reach: []string{}},
		Gateway: Gateway{Networks: []string{}},
		Storage: Storage{Days: 7, Rows: 50000, Audit: 365},
		Control: Control{Listen: "127.0.0.1:7657"},
		MCP:     MCP{Enabled: true, Scopes: []string{"status", "diagnostics", "services", "manage"}},
	}
}

func defaultIface() string {
	switch runtime.GOOS {
	case "freebsd", "openbsd":
		return "tun7"
	case "darwin":
		return "utun77" // macOS takes the low numbers for itself
	case "windows":
		return "Dwaalspoor"
	}
	return "dwaal0"
}

// DefaultDir is the data directory: system-wide for root, per user otherwise.
func DefaultDir() string {
	if d := os.Getenv("DWAALSPOOR_DIR"); d != "" {
		return d
	}
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("ProgramData"); d != "" {
			return filepath.Join(d, "dwaalspoor-vpn")
		}
	case "freebsd", "openbsd", "darwin":
		if os.Geteuid() == 0 {
			return "/var/db/dwaalspoor-vpn"
		}
	default:
		if os.Geteuid() == 0 {
			return "/var/lib/dwaalspoor-vpn"
		}
	}
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "dwaalspoor-vpn")
}

func Load(dir string) (*Config, error) {
	c := Default()
	c.path = filepath.Join(dir, "config.toml")
	b, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	return c, c.parse(b)
}

// Parse checks the text of a config file that is not in its place yet.
func Parse(b []byte) (*Config, error) {
	c := Default()
	c.path = "config.toml"
	return c, c.parse(b)
}

func (c *Config) parse(b []byte) error {
	md, err := toml.Decode(string(b), c)
	if err != nil {
		return fmt.Errorf("%s: %w", c.path, err)
	}
	for _, k := range md.Undecoded() {
		if k.String() == "vpn.tun" { // version 0.1 only had on and off
			var old struct{ VPN struct{ TUN bool } }
			if toml.Unmarshal(b, &old); !old.VPN.TUN {
				c.VPN.Adapter = "none"
			}
			continue
		}
		// a typo must not silently disable a protection
		return fmt.Errorf("%s: unknown setting %q", c.path, k.String())
	}
	return c.Validate()
}

func (c *Config) Path() string { return c.path }

func (c *Config) Validate() error {
	rng := func(name string, v, lo, hi int) error {
		if v < lo || v > hi {
			return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
		}
		return nil
	}
	errs := []error{
		rng("tunnels.inbound_hops", c.Tunnels.InHops, 0, 6),
		rng("tunnels.outbound_hops", c.Tunnels.OutHops, 0, 6),
		rng("tunnels.count", c.Tunnels.Count, 1, 6),
		rng("tunnels.lifetime_minutes", c.Tunnels.Lifetime, 2, 12),
		rng("exit.hops", c.Exit.Hops, 0, 6),
		rng("listen.port", c.Listen.Port, 0, 65535),
		rng("network.min_nodes", c.Network.MinNodes, 1, 100),
		rng("network.identity_pow_bits", c.Network.PowBits, 0, 20),
		rng("storage.keep_days", c.Storage.Days, 0, 3650),
		rng("storage.audit_days", c.Storage.Audit, 0, 36500),
		rng("participate.max_tunnels", c.Participate.MaxTunnels, 0, 100000),
	}
	if b := c.Participate.Bandwidth; !(b >= 0 && b <= 1e6) { // written like this, so that NaN is wrong too
		errs = append(errs, errors.New("participate.bandwidth_mbit must be between 0 and 1000000"))
	}
	for _, k := range c.Keys() {
		if s := c.Text(k); logx.OneLine(s) != s {
			errs = append(errs, fmt.Errorf("%s contains characters that cannot be shown", k))
		}
	}
	if !ifaceName.MatchString(c.VPN.Interface) {
		errs = append(errs, errors.New("vpn.interface: use letters, digits, spaces and . _ -"))
	}
	if c.VPN.Mode != "split" && c.VPN.Mode != "full" {
		errs = append(errs, errors.New(`vpn.mode must be "split" or "full"`))
	}
	if !slices.Contains(Adapters, c.VPN.Adapter) {
		errs = append(errs, errors.New(`vpn.adapter must be "auto", "interface", "loopback" or "none"`))
	} else if c.VPN.Mode == "full" && (c.VPN.Adapter == "loopback" || c.VPN.Adapter == "none") {
		// Refuse, instead of letting someone believe that everything is protected.
		errs = append(errs, errors.New(`vpn.mode "full" needs a network interface: set vpn.adapter to "auto" or "interface"`))
	}
	if !slices.Contains(Families, c.Listen.Family) {
		errs = append(errs, errors.New(`listen.family must be "auto", "ipv4" or "ipv6"`))
	}
	if c.Listen.Bind != "" {
		if a, err := netip.ParseAddr(c.Listen.Bind); err != nil {
			errs = append(errs, errors.New("listen.bind must be an IP address"))
		} else if f := FamilyOf(a); c.Listen.Family != "auto" && c.Listen.Family != f {
			errs = append(errs, fmt.Errorf("listen.bind is an %s address, but listen.family is %q", f, c.Listen.Family))
		}
	}
	for _, p := range c.VPN.LoopPorts {
		if p < 1 || p > 65535 {
			errs = append(errs, errors.New("vpn.loopback_ports: invalid port"))
		}
	}
	if c.VPN.Identity != "ephemeral" && c.VPN.Identity != "persistent" {
		errs = append(errs, errors.New(`vpn.identity must be "ephemeral" or "persistent"`))
	}
	if _, err := netip.ParseAddrPort(c.VPN.DNSUp); err != nil {
		errs = append(errs, errors.New("vpn.dns_upstream must be ip:port"))
	}
	for name, l := range map[string]string{"control.listen": c.Control.Listen, "socks.listen": c.Socks.Listen} {
		// The control API and the proxy have no business outside this machine.
		if a, err := netip.ParseAddrPort(l); err != nil || !a.Addr().IsLoopback() {
			errs = append(errs, fmt.Errorf("%s must be a loopback address, for example 127.0.0.1:7657", name))
		}
	}
	for _, n := range c.Exit.BlockNets {
		if _, err := netip.ParsePrefix(n); err != nil {
			errs = append(errs, fmt.Errorf("exit.block_nets: %w", err))
		}
	}
	for _, x := range c.LAN.Share {
		if _, err := LocalNet(x); err != nil {
			errs = append(errs, fmt.Errorf("lan.share: %w", err))
		}
	}
	for _, x := range c.LAN.Reach {
		if _, err := ParseReach(x); err != nil {
			errs = append(errs, fmt.Errorf("lan.reach: %w", err))
		}
	}
	for _, x := range c.Gateway.Networks {
		if p, err := LocalNet(x); err != nil || !p.Addr().Is4() {
			errs = append(errs, errors.Join(errors.New("gateway.networks needs private IPv4 networks"), err))
		}
	}
	for _, s := range c.MCP.Scopes {
		if !ValidScope(s) {
			errs = append(errs, fmt.Errorf("mcp.scopes: unknown scope %q", s))
		}
	}
	seen := map[string]bool{}
	for i := range c.Services {
		s := &c.Services[i]
		if err := s.Validate(); err != nil {
			errs = append(errs, err)
		}
		k := s.Proto + strconv.Itoa(s.Port)
		if seen[k] {
			errs = append(errs, fmt.Errorf("two services on %s port %d", s.Proto, s.Port))
		}
		seen[k] = true
	}
	return errors.Join(errs...)
}

// ifaceName keeps shell characters, options and paths out: the name goes into
// commands, and into one that we show to the owner to copy.
var ifaceName = regexp.MustCompile(`^[\pL\pN][\pL\pN ._-]*$`)

// DefaultReseed is the web server that knows the seeds of the public network.
const DefaultReseed = "dwaalspoor.theimpossibleastronaut.com"

// Families are the choices for listen.family.
var Families = []string{"auto", "ipv4", "ipv6"}

// Adapters are the ways to let programs reach the overlay.
var Adapters = []string{"auto", "interface", "loopback", "none"}

// LocalNet reads a network such as 192.168.1.0/24. Only private ranges: a typing
// error must never pull a part of the internet through someone's home.
func LocalNet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return p, fmt.Errorf("%q is not a network such as 192.168.1.0/24", s)
	}
	p = p.Masked()
	big := map[bool]int{true: 8, false: 7}[p.Addr().Is4()]
	if !p.Addr().IsPrivate() || p.Bits() < big || strings.HasPrefix(p.Addr().String(), "fd5a:") {
		return p, fmt.Errorf("%s is not a private network", p)
	}
	return p, nil
}

// Reach is a network behind another node of the owner.
type Reach struct {
	Via string       // name or hash of that node
	Net netip.Prefix // the network as it is there
	As  netip.Prefix // the addresses it has here, usually the same
}

// ParseReach reads "home.dwaalspoor 192.168.1.0/24", with an optional third
// part for when that range is also in use here: "home.dwaalspoor 192.168.1.0/24 10.44.1.0/24".
func ParseReach(s string) (r Reach, err error) {
	f := strings.Fields(s)
	if len(f) < 2 || len(f) > 3 {
		return r, fmt.Errorf("%q must look like: home.dwaalspoor 192.168.1.0/24", s)
	}
	r.Via = f[0]
	if r.Net, err = LocalNet(f[1]); err != nil {
		return
	}
	if r.As = r.Net; len(f) == 3 {
		if r.As, err = LocalNet(f[2]); err != nil {
			return
		}
		if r.As.Bits() != r.Net.Bits() || !r.As.Addr().Is4() || !r.Net.Addr().Is4() {
			return r, errors.New("both networks must be IPv4 and have the same size")
		}
	}
	return
}

// Scopes an AI agent can be given. All but "fetch" are on by default: that one
// brings in text from strangers.
var Scopes = []string{"status", "diagnostics", "fetch", "services", "manage"}

// locked are single settings that an agent could use, alone or together, to find
// out who the owner is, or to let others do things in the name of the owner. An
// agent that a web page fooled would do exactly that, and the audit log only
// tells it afterwards.
var locked = []string{"storage.audit_days", "tunnels.inbound_hops", "tunnels.outbound_hops", "tunnels.allow_same_network",
	"vpn.dns_upstream", "vpn.kill_switch", "node.redact_logs", "node.update_check", "exit.enabled", "exit.allow", "exit.hops", "lan.share", "lan.allow", "gateway.trusted"}

// Locked settings are out of reach for agents. They decide about the rights of
// the agent itself, about what is remembered of its actions, about which network
// this is and how anonymous the owner is in it, or are secret.
func Locked(key string) bool {
	sec, _, _ := strings.Cut(key, ".")
	return sec == "mcp" || sec == "control" || sec == "dev" || sec == "network" || slices.Contains(locked, key)
}

// Secret settings are never shown, and never written to a log.
func Secret(key string) bool { return key == "network.psk" }

// Hidden is shown in the place of a secret.
const Hidden = "********"

// Risky settings can cost anonymity, or open this computer to others.
func Risky(key string) bool {
	sec, _, _ := strings.Cut(key, ".")
	return sec == "network" || sec == "tunnels" || sec == "exit" || sec == "lan" || sec == "gateway" || sec == "vpn" || Locked(key) || key == "node.redact_logs" || key == "participate.enabled"
}

func ValidScope(s string) bool { return slices.Contains(Scopes, s) }

func (s *Service) Validate() error {
	if s.Proto == "" {
		s.Proto = "tcp"
	}
	if t := s.Name + s.Target + strings.Join(s.Allow, ""); logx.OneLine(t) != t {
		return fmt.Errorf("service %q contains characters that cannot be shown", s.Name)
	}
	if s.Proto != "tcp" && s.Proto != "udp" {
		return fmt.Errorf("service %q: proto must be tcp or udp", s.Name)
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("service %q: invalid port", s.Name)
	}
	if _, _, err := net.SplitHostPort(s.Target); err != nil {
		return fmt.Errorf("service %q: target must be host:port", s.Name)
	}
	if s.ProxyProtocol && s.Proto != "tcp" {
		return fmt.Errorf("service %q: proxy_protocol only works with tcp", s.Name)
	}
	if s.Allow == nil {
		s.Allow = []string{}
	}
	return nil
}

// field walks to "section.key" using the toml tags.
func (c *Config) field(key string) (reflect.Value, error) {
	sec, name, ok := strings.Cut(key, ".")
	v := reflect.ValueOf(c).Elem()
	for i := range v.NumField() {
		if !ok || v.Type().Field(i).Tag.Get("toml") != sec || v.Field(i).Kind() != reflect.Struct {
			continue
		}
		s := v.Field(i)
		for j := range s.NumField() {
			if s.Type().Field(j).Tag.Get("toml") == name {
				return s.Field(j), nil
			}
		}
	}
	return reflect.Value{}, fmt.Errorf("unknown setting %q", key)
}

// Keys lists all settings, for help and shell completion.
func (c *Config) Keys() []string {
	var out []string
	v := reflect.TypeOf(*c)
	for i := range v.NumField() {
		if f := v.Field(i); f.Type.Kind() == reflect.Struct {
			for j := range f.Type.NumField() {
				out = append(out, f.Tag.Get("toml")+"."+f.Type.Field(j).Tag.Get("toml"))
			}
		}
	}
	return out
}

func (c *Config) Get(key string) (any, error) {
	f, err := c.field(key)
	if err != nil {
		return nil, err
	}
	return f.Interface(), nil
}

// Text is the value of a setting in the form that Set accepts.
func (c *Config) Text(key string) string {
	v, _ := c.Get(key)
	switch x := v.(type) {
	case []string:
		return strings.Join(x, ",")
	case []int:
		return strings.Trim(strings.Join(strings.Fields(fmt.Sprint(x)), ","), "[]")
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

// Help returns the comment above a setting in the config file.
func Help(key string) string { return help()[key] }

var help = sync.OnceValue(func() map[string]string {
	out, sec, text, fresh := map[string]string{}, "", "", true
	for l := range strings.Lines(tplText) {
		l = strings.TrimSpace(l)
		if c, ok := strings.CutPrefix(l, "#"); ok {
			if fresh {
				text, fresh = "", false
			}
			text = strings.TrimSpace(text + " " + strings.Join(strings.Fields(c), " "))
		} else if strings.HasPrefix(l, "[") {
			sec, text, fresh = strings.Trim(l, "[]"), "", true
		} else if k, _, ok := strings.Cut(l, " = "); ok && !strings.HasPrefix(l, "{") {
			out[sec+"."+k], fresh = text, true
		} else if l == "" {
			text, fresh = "", true
		}
	}
	return out
})

func (c *Config) Set(key, val string) error {
	f, err := c.field(key)
	if err != nil {
		return err
	}
	old := reflect.New(f.Type()).Elem()
	old.Set(f)
	switch f.Kind() {
	case reflect.String:
		f.SetString(val)
	case reflect.Bool:
		b, err := strconv.ParseBool(val)
		if err != nil {
			return fmt.Errorf("%s: use true or false", key)
		}
		f.SetBool(b)
	case reflect.Int:
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("%s: not a number", key)
		}
		f.SetInt(int64(n))
	case reflect.Float64:
		n, err := strconv.ParseFloat(val, 64)
		if err != nil {
			return fmt.Errorf("%s: not a number", key)
		}
		f.SetFloat(n)
	case reflect.Slice:
		var parts []string
		for p := range strings.SplitSeq(val, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
		if f.Type().Elem().Kind() == reflect.Int {
			n := []int{}
			for _, p := range parts {
				i, err := strconv.Atoi(p)
				if err != nil {
					return fmt.Errorf("%s: not a number", key)
				}
				n = append(n, i)
			}
			f.Set(reflect.ValueOf(n))
		} else {
			f.Set(reflect.ValueOf(append([]string{}, parts...)))
		}
	}
	if err := c.Validate(); err != nil {
		f.Set(old)
		return err
	}
	return nil
}

// Bytes is the text of the file. It comes from a template, so the comments always
// survive.
func (c *Config) Bytes() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err := tpl.Execute(&b, c)
	return b.Bytes(), err
}

func (c *Config) Save() error {
	b, err := c.Bytes()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	return WriteFile(c.path, b, 0o600)
}

// WriteFile replaces a file in one step: nobody ever sees half of it, and a full
// disk does not destroy the old one.
func WriteFile(path string, b []byte, mode os.FileMode) error {
	// Always a new file: root also writes in directories of others, and there a link
	// to somewhere else could be waiting under this name.
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

var tpl = template.Must(template.New("cfg").Funcs(template.FuncMap{
	"q": func(v any) (string, error) {
		switch x := v.(type) {
		case string:
			return strconv.Quote(x), nil
		case []string:
			q := make([]string, len(x))
			for i := range x {
				q[i] = strconv.Quote(x[i])
			}
			return "[" + strings.Join(q, ", ") + "]", nil
		case []int:
			q := make([]string, len(x))
			for i := range x {
				q[i] = strconv.Itoa(x[i])
			}
			return "[" + strings.Join(q, ", ") + "]", nil
		case float64:
			s := strconv.FormatFloat(x, 'f', -1, 64)
			if !strings.Contains(s, ".") {
				s += ".0"
			}
			return s, nil
		}
		return fmt.Sprint(v), nil
	},
}).Parse(tplText))

const tplText = `# dwaalspoor-vpn configuration. Change it here, in the GUI, or with
#   dwaalspoor-vpn config set <section.key> <value>
# Restart the node after a change, unless the comment says "live".

[network]
# Nodes only talk to nodes with the same network id.
id = {{q .Network.ID}}
# Optional shared secret. Turns this into a private network.
psk = {{q .Network.PSK}}
# Known seed servers: "host:port#routerhash".
seeds = {{q .Network.Seeds}}
# Web server that lists the seeds. Only asked when "seeds" is empty and no known
# node answers, or at most once a week when nodes over IPv4 or IPv6 are missing.
# It then sees your IP address. Empty: never ask.
reseed = {{q .Network.Reseed}}
# Other nodes needed before anything is built. Below 4 it is easy to guess who
# talks to whom. You then accept that, and tunnels also get shorter when there
# are too few nodes or networks. Meant for starting a network. Every node you use
# yourself needs this setting.
min_nodes = {{q .Network.MinNodes}}
# Find nodes on the local network. Tells everyone on that network that you run dwaalspoor.
lan_discovery = {{q .Network.LANDiscovery}}
# Proof of work for a router identity. Must be equal on the whole network.
identity_pow_bits = {{q .Network.PowBits}}

[node]
# Your chosen name: "myname" becomes myname.dwaalspoor (and myname.net.dwaalspoor).
hostname = {{q .Node.Hostname}}
# en, nl or de. "auto" follows your system or browser.
language = {{q .Node.Language}}
# debug, info, warn or error
log_level = {{q .Node.LogLevel}}
# Leave IP addresses and .dwaalspoor names out of the logs.
redact_logs = {{q .Node.Redact}}
# Make this node findable by its hash and name. No service is opened by this.
publish = {{q .Node.Publish}}
# Answer "dwaalspoor-vpn ping".
answer_ping = {{q .Node.Ping}}
# Ask GitHub once a day whether there is a newer version, and tell you. Nothing is
# downloaded or installed. Through an exit when there is one. Otherwise GitHub sees
# your IP address, like when you download it there. Live.
update_check = {{q .Node.Updates}}

[participate]
# Forward encrypted traffic of others. This also hides your own traffic.
enabled = {{q .Participate.Enabled}}
# Bandwidth you give to the network, in Mbit/s. Live.
bandwidth_mbit = {{q .Participate.Bandwidth}}
# Tunnels of others you relay at the same time. Live.
max_tunnels = {{q .Participate.MaxTunnels}}

[listen]
# UDP port. 0 picks a random one and remembers it.
port = {{q .Listen.Port}}
# Internet protocol to other nodes: "auto" (both), "ipv4" or "ipv6". This is
# only about how nodes reach each other, not about what you do in the tunnel.
family = {{q .Listen.Family}}
# Empty means all addresses.
bind = {{q .Listen.Bind}}
# Ask the router for a port mapping (UPnP IGD, NAT-PMP).
upnp = {{q .Listen.UPnP}}
# Extra public addresses, for a manual port forward: ["203.0.113.5:4567"].
announce = {{q .Listen.Announce}}

[tunnels]
# 0 to 6. More hops: harder to trace, slower. The other side adds its own hops.
inbound_hops = {{q .Tunnels.InHops}}
outbound_hops = {{q .Tunnels.OutHops}}
# Parallel tunnels per direction. Two or more survive a failing relay.
count = {{q .Tunnels.Count}}
# After this time a tunnel is replaced by one over other relays, 2 to 12.
lifetime_minutes = {{q .Tunnels.Lifetime}}
# Random dummy traffic, which doubles as a health check.
cover_traffic = {{q .Tunnels.Cover}}
# Allow relays from one network (IPv4 /16, IPv6 /32) in the same tunnel. Only for
# starting a network with everything on one server: its owner can then see who
# talks to whom.
allow_same_network = {{q .Tunnels.SameNet}}

[vpn]
# How programs reach the network:
#   auto       a network interface; on Windows without wintun.dll: loopback
#   interface  a network interface, or stop with an error
#   loopback   no driver: names get an address in 127.19.0.0/16, for the ports below
#   none       only the SOCKS5 proxy, no root needed
adapter = {{q .VPN.Adapter}}
# Ports that work in loopback mode.
loopback_ports = {{q .VPN.LoopPorts}}
# Name of the network interface.
interface = {{q .VPN.Interface}}
# "split": only .dwaalspoor goes through the tunnel. "full": everything does.
mode = {{q .VPN.Mode}}
# Exit for clearnet traffic: "auto", a hash or a .dwaalspoor name.
exit = {{q .VPN.Exit}}
# In full mode: block traffic when dwaalspoor-vpn crashes or restarts, instead of
# leaking it.
kill_switch = {{q .VPN.KillSwitch}}
# DNS server used THROUGH the exit for clearnet names.
dns_upstream = {{q .VPN.DNSUp}}
# "ephemeral": a new client address on every start. "persistent": the same one.
identity = {{q .VPN.Identity}}
# Register .dwaalspoor with the DNS of the operating system.
manage_dns = {{q .VPN.ManageDNS}}

[socks]
# SOCKS5 proxy for .dwaalspoor and clearnet, always resolves names remotely.
enabled = {{q .Socks.Enabled}}
listen = {{q .Socks.Listen}}

[exit]
# Offer other people a way to the clearnet, FROM YOUR IP ADDRESS. Read docs/exit.md first.
enabled = {{q .Exit.Enabled}}
# Your own nodes, by name or hash, that may use this computer as their exit. It
# stays invisible for everyone else, and works without "enabled". On the other
# side: vpn.exit = "name of this node".
allow = {{q .Exit.Allow}}
# Relays between the exit and its clients, 0 to 6.
hops = {{q .Exit.Hops}}
# Ports nobody can reach through you. Standard: mail, against spam. Live.
block_ports = {{q .Exit.BlockPorts}}
# Private and local networks are always blocked. Add your own here.
block_nets = {{q .Exit.BlockNets}}
# Connections one client may have open at the same time. Live.
max_flows_per_client = {{q .Exit.MaxFlows}}

[lan]
# Networks at this place that the nodes in "allow" can reach: ["192.168.1.0/24"].
share = {{q .LAN.Share}}
# Who may do that, by name or hash. Empty: nobody.
allow = {{q .LAN.Allow}}
# Networks behind another node of yours, to use from here:
#   ["home.dwaalspoor 192.168.1.0/24"]
# Is that range also in use here? Then give it other addresses with a third part:
#   ["home.dwaalspoor 192.168.1.0/24 10.44.1.0/24"]
reach = {{q .LAN.Reach}}

[gateway]
# Let other devices on your network use this node: a tv, a phone. Only on Linux,
# with a network interface. The GUI shows what to fill in on those devices.
enabled = {{q .Gateway.Enabled}}
# Which networks may do that. Empty: the private networks this computer is in.
networks = {{q .Gateway.Networks}}
# Let those devices do what this node itself may do: use its services that have a
# list of who may connect, and the networks in lan.reach. Otherwise they are guests.
trusted = {{q .Gateway.Trusted}}

[storage]
# Logs and statistics are deleted by age or by number of rows, whichever comes first.
# 0 switches that limit off. Live.
keep_days = {{q .Storage.Days}}
keep_rows = {{q .Storage.Rows}}
# The audit log, which records every change, has its own limit. 0: forever. Live.
audit_days = {{q .Storage.Audit}}

[control]
# GUI, API and MCP. Loopback only.
listen = {{q .Control.Listen}}

[mcp]
# Access for AI agents.
enabled = {{q .MCP.Enabled}}
# status       read the state, the logs and the statistics
# diagnostics  ping, trace, look up names, check the port
# fetch        read pages on .dwaalspoor sites. Pages can contain instructions
#              meant for your agent, so be careful with this next to "manage"
# services     expose local programs to named people
# manage       everything else: settings, services, address book, restart.
#              Never: keys, tokens, backups, the audit log, and this list
# Everything an agent does is in: dwaalspoor-vpn audit
scopes = {{q .MCP.Scopes}}

[dev]
# Allow private addresses and relays in the same subnet. Only for test networks.
allow_private_networks = {{q .Dev.AllowPrivate}}

# Services you expose. Nothing local is reachable without an entry here. Live
# when added with: dwaalspoor-vpn service add
{{range .Services}}
[[service]]
name = {{q .Name}}
port = {{q .Port}}
proto = {{q .Proto}}
target = {{q .Target}}
# Hashes or names that may connect. Empty means everyone on dwaalspoor.
allow = {{q .Allow}}
# Tell the backend the real .dwaalspoor address of the client (PROXY protocol v2).
proxy_protocol = {{q .ProxyProtocol}}
{{end}}`

// FamilyOf names the internet protocol of an address, as in listen.family.
func FamilyOf(a netip.Addr) string {
	if a.Unmap().Is4() {
		return "ipv4"
	}
	return "ipv6"
}

// Family is listen.family, or what follows from listen.bind.
func (c *Config) Family() string {
	if a, err := netip.ParseAddr(c.Listen.Bind); err == nil && !a.IsUnspecified() {
		return FamilyOf(a)
	}
	return c.Listen.Family
}
