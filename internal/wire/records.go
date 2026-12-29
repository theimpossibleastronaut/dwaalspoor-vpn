package wire

import (
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/ident"
)

// Capabilities a router announces.
const (
	CapRelay        uint16 = 1 << iota // forwards tunnels and stores DHT records
	CapReachable                       // accepts direct inbound connections
	CapExit                            // offers a route to the clearnet
	CapSeed                            // hands out peers to newcomers
	CapIntermittent                    // laptop or bad connection: avoid for gateways
	CapIPv4                            // can connect to others over IPv4
	CapIPv6                            // and over IPv6. Neither: an old version that does not say
)

const (
	MaxAddrs       = 4
	MaxIntroducers = 3
	MaxLeases      = 6
	ctxRouter      = "router-info"
	ctxLease       = "lease-set"
	ctxName        = "name-record"
)

// Limits on clock differences between honest nodes.
const (
	MaxClockSkew  = 5 * time.Minute
	RouterMaxAge  = 26 * time.Hour
	NameLifetime  = 30 * 24 * time.Hour
	LeaseSetLimit = 15 * time.Minute
)

type Introducer struct {
	Router ident.Hash
	Addr   netip.AddrPort
}

// RouterInfo is the signed public business card of a router.
type RouterInfo struct {
	NetID       [8]byte
	SigPub      []byte
	KEMPub      []byte
	PowNonce    uint64
	Published   time.Time
	Caps        uint16
	Bandwidth   uint32 // kbit/s offered to the network
	Addrs       []netip.AddrPort
	Introducers []Introducer
	ExitDest    ident.Hash
	Version     string
	Sig         []byte

	hash ident.Hash
	raw  []byte
}

func (r *RouterInfo) Hash() ident.Hash {
	if r.hash.IsZero() {
		r.hash = ident.RouterHash(r.SigPub, r.KEMPub)
	}
	return r.hash
}
func (r *RouterInfo) Has(c uint16) bool { return r.Caps&c == c }

// Talks tells over which internet protocols a router can connect to others.
func (r *RouterInfo) Talks() (v4, v6 bool) {
	if r.Caps&(CapIPv4|CapIPv6) == 0 {
		return true, true // unknown: give it a chance
	}
	return r.Has(CapIPv4), r.Has(CapIPv6)
}

// Reaches tells whether r can open a connection to o, as far as the internet
// protocol goes. A tunnel only works when every hop reaches the next.
func (r *RouterInfo) Reaches(o *RouterInfo) bool {
	v4, v6 := r.Talks()
	for _, a := range o.Addrs {
		if a.Addr().Unmap().Is4() && v4 || a.Addr().Is6() && !a.Addr().Is4In6() && v6 {
			return true
		}
	}
	if len(o.Addrs) > 0 {
		return false
	}
	o4, o6 := o.Talks() // behind NAT: an introducer helps, but not across protocols
	return v4 && o4 || v6 && o6
}

// Address returns the address of o that r can use best, if there is one.
func (r *RouterInfo) Address(addrs []netip.AddrPort) (best netip.AddrPort) {
	v4, v6 := r.Talks()
	for _, a := range addrs {
		is4 := a.Addr().Unmap().Is4()
		if is4 && v4 || !is4 && v6 {
			return a
		}
	}
	return
}

// Records have a format number. Format 1 is what we write. Format 2 is the same
// with room for extra fields at the end, which we skip: a later version can add
// something without losing the nodes that do not know it. Anything higher is
// ErrNewer: ignore it, but never blame the one who passed it on.
var ErrNewer = errors.New("wire: record of a newer version")

func format(r *Reader) (byte, error) {
	switch f := r.U8(); {
	case r.Err != nil || f == 0:
		return 0, ErrFormat
	case f > 2:
		return 0, ErrNewer
	default:
		return f, nil
	}
}

func skipExtra(r *Reader, f byte) {
	if f == 2 {
		r.Bytes(1024)
	}
}

func (r *RouterInfo) body() []byte {
	w := &Writer{B: make([]byte, 0, 8192)}
	w.U8(1).Raw(r.NetID[:]).Raw(r.SigPub).Raw(r.KEMPub).U64(r.PowNonce).U64(uint64(r.Published.Unix()))
	w.U16(r.Caps).U32(r.Bandwidth).U8(uint8(len(r.Addrs)))
	for _, a := range r.Addrs {
		w.Addr(a)
	}
	w.U8(uint8(len(r.Introducers)))
	for _, i := range r.Introducers {
		w.Hash(i.Router).Addr(i.Addr)
	}
	return w.Hash(r.ExitDest).Str(r.Version).B
}

func (r *RouterInfo) Sign(k *ident.Keys) {
	b := r.body()
	r.Sig = k.Sig.Sign(ctxRouter, b)
	r.hash = k.Hash
	r.raw = append(b, r.Sig...)
}

func (r *RouterInfo) Encode() []byte { return r.raw }

// DecodeRouterInfo parses and verifies. A RouterInfo that is returned without
// error always has a valid signature and belongs to its hash.
func DecodeRouterInfo(b []byte) (*RouterInfo, error) {
	b = slices.Clone(b) // the fields point into it: one copy, not two
	rd := &Reader{B: b}
	r := &RouterInfo{}
	f, err := format(rd)
	if err != nil {
		return nil, err
	}
	copy(r.NetID[:], rd.take(8))
	r.SigPub, r.KEMPub = rd.view(cryptox.SigPublicSize), rd.view(cryptox.KEMPublicSize)
	r.PowNonce = rd.U64()
	r.Published = time.Unix(int64(rd.U64()), 0)
	r.Caps, r.Bandwidth = rd.U16(), rd.U32()
	n := int(rd.U8())
	if n > MaxAddrs {
		return nil, ErrFormat
	}
	for range n {
		r.Addrs = append(r.Addrs, rd.Addr())
	}
	if n = int(rd.U8()); n > MaxIntroducers {
		return nil, ErrFormat
	}
	for range n {
		r.Introducers = append(r.Introducers, Introducer{rd.Hash(), rd.Addr()})
	}
	r.ExitDest, r.Version = rd.Hash(), rd.Str()
	if len(r.Version) > 32 { // ends up on screens: no room for tricks
		return nil, ErrFormat
	}
	for _, c := range []byte(r.Version) {
		if c < 0x20 || c > 0x7e {
			return nil, ErrFormat
		}
	}
	skipExtra(rd, f)
	signed := len(b) - len(rd.B)
	r.Sig = rd.view(cryptox.SigSize)
	if err := rd.Done(); err != nil {
		return nil, err
	}
	if err := cryptox.Verify(r.SigPub, ctxRouter, b[:signed], r.Sig); err != nil {
		return nil, err
	}
	r.raw = b
	r.Hash()
	return r, nil
}

// Lease points to the entrance of an inbound tunnel of a destination.
type Lease struct {
	Gateway ident.Hash
	Addr    netip.AddrPort
	Tunnel  uint32
	Expires time.Time
}

func (l Lease) put(w *Writer) {
	w.Hash(l.Gateway).Addr18(l.Addr).U32(l.Tunnel).U32(uint32(l.Expires.Unix()))
}
func getLease(r *Reader) Lease {
	return Lease{r.Hash(), r.Addr18(), r.U32(), time.Unix(int64(r.U32()), 0)}
}

func EncodeLeases(ls []Lease) []byte {
	w := &Writer{}
	w.U8(uint8(len(ls)))
	for _, l := range ls {
		l.put(w)
	}
	return w.B
}

func DecodeLeases(b []byte) ([]Lease, error) {
	r := &Reader{B: b}
	n := int(r.U8())
	if n > MaxLeases {
		return nil, ErrFormat
	}
	var out []Lease
	for range n {
		out = append(out, getLease(r))
	}
	return out, r.Done()
}

// LeaseSet tells the network how to reach a destination, not where it is.
type LeaseSet struct {
	SigPub    []byte
	KEMPub    []byte
	Published time.Time
	PowBits   uint8 // puzzle difficulty wanted for a handshake
	Leases    []Lease
	Sig       []byte

	hash ident.Hash
	raw  []byte
}

func (l *LeaseSet) Hash() ident.Hash {
	if l.hash.IsZero() {
		l.hash = ident.DestHash(l.SigPub, l.KEMPub)
	}
	return l.hash
}

func (l *LeaseSet) Expires() time.Time {
	var t time.Time
	for _, x := range l.Leases {
		if x.Expires.After(t) {
			t = x.Expires
		}
	}
	return t
}

func (l *LeaseSet) Sign(k *ident.Keys) {
	w := &Writer{B: make([]byte, 0, 8192)}
	w.U8(1).Raw(l.SigPub).Raw(l.KEMPub).U64(uint64(l.Published.Unix())).U8(l.PowBits).Raw(EncodeLeases(l.Leases))
	l.Sig = k.Sig.Sign(ctxLease, w.B)
	l.raw = append(w.B, l.Sig...)
	l.hash = k.Hash
}

func (l *LeaseSet) Encode() []byte { return l.raw }

func DecodeLeaseSet(b []byte, now time.Time) (*LeaseSet, error) {
	b = slices.Clone(b) // the fields point into it: one copy, not two
	r := &Reader{B: b}
	l := &LeaseSet{}
	f, err := format(r)
	if err != nil {
		return nil, err
	}
	l.SigPub, l.KEMPub = r.view(cryptox.SigPublicSize), r.view(cryptox.KEMPublicSize)
	l.Published = time.Unix(int64(r.U64()), 0)
	l.PowBits = r.U8()
	n := int(r.U8())
	if n > MaxLeases {
		return nil, ErrFormat
	}
	for range n {
		l.Leases = append(l.Leases, getLease(r))
	}
	skipExtra(r, f)
	signed := len(b) - len(r.B)
	l.Sig = r.view(cryptox.SigSize)
	if err := r.Done(); err != nil {
		return nil, err
	}
	if l.Published.After(now.Add(MaxClockSkew)) || l.Expires().After(now.Add(LeaseSetLimit+MaxClockSkew)) {
		return nil, errors.New("wire: lease set from the future")
	}
	if !l.Expires().After(now) {
		return nil, errors.New("wire: lease set expired")
	}
	if err := cryptox.Verify(l.SigPub, ctxLease, b[:signed], l.Sig); err != nil {
		return nil, err
	}
	l.raw = b
	l.Hash()
	return l, nil
}

// NameRecord maps a chosen name to a destination hash.
type NameRecord struct {
	Name       string
	SigPub     []byte
	KEMPub     []byte
	Registered time.Time
	Renewed    time.Time
	Nonce      uint64
	Sig        []byte

	hash ident.Hash
	raw  []byte
}

func (n *NameRecord) Dest() ident.Hash {
	if n.hash.IsZero() {
		n.hash = ident.DestHash(n.SigPub, n.KEMPub)
	}
	return n.hash
}
func (n *NameRecord) Expires() time.Time { return n.Renewed.Add(NameLifetime) }

// NameDifficulty makes short, attractive names more expensive to claim.
func NameDifficulty(name string) int {
	return 18 + max(0, 8-len(name))
}

func NameSubject(name string, dest ident.Hash) []byte {
	return append([]byte("dwaalspoor/v1 name "+name+" "), dest[:]...)
}

func (n *NameRecord) Sign(k *ident.Keys) {
	w := &Writer{B: make([]byte, 0, 8192)}
	w.U8(1).Str(n.Name).Raw(n.SigPub).Raw(n.KEMPub).U64(uint64(n.Registered.Unix())).U64(uint64(n.Renewed.Unix())).U64(n.Nonce)
	n.Sig = k.Sig.Sign(ctxName, w.B)
	n.raw = append(w.B, n.Sig...)
	n.hash = k.Hash
}

func (n *NameRecord) Encode() []byte { return n.raw }

func DecodeNameRecord(b []byte, now time.Time) (*NameRecord, error) {
	b = slices.Clone(b) // the fields point into it: one copy, not two
	r := &Reader{B: b}
	n := &NameRecord{}
	f, err := format(r)
	if err != nil {
		return nil, err
	}
	n.Name = r.Str()
	n.SigPub, n.KEMPub = r.view(cryptox.SigPublicSize), r.view(cryptox.KEMPublicSize)
	n.Registered, n.Renewed = time.Unix(int64(r.U64()), 0), time.Unix(int64(r.U64()), 0)
	n.Nonce = r.U64()
	skipExtra(r, f)
	signed := len(b) - len(r.B)
	n.Sig = r.view(cryptox.SigSize)
	if err := r.Done(); err != nil {
		return nil, err
	}
	if c, err := ident.CleanName(n.Name); err != nil || c != n.Name {
		return nil, ErrFormat
	}
	if n.Renewed.After(now.Add(MaxClockSkew)) || n.Registered.After(n.Renewed) || !n.Expires().After(now) {
		return nil, errors.New("wire: name record outside its validity")
	}
	if !cryptox.CheckHashcash(NameSubject(n.Name, n.Dest()), n.Nonce, NameDifficulty(n.Name)) {
		return nil, errors.New("wire: name record without proof of work")
	}
	if err := cryptox.Verify(n.SigPub, ctxName, b[:signed], n.Sig); err != nil {
		return nil, err
	}
	n.raw = b
	return n, nil
}

// DHT keys. A LeaseSet is stored under the IPv6 address of the destination, so
// it can also be found when only the address is known.
func LeaseKey(a netip.Addr) ident.Hash {
	b := a.As16()
	return sha256.Sum256(append([]byte("dwaalspoor/v1 lease-key "), b[:]...))
}
func NameKey(name string) ident.Hash {
	return sha256.Sum256([]byte("dwaalspoor/v1 name-key " + name))
}

// RoutingKey rotates the key space every UTC day. An attacker who computes an
// identity close to a victim has to start over tomorrow, with new work.
func RoutingKey(h ident.Hash, now time.Time) ident.Hash {
	return sha256.Sum256(append(h[:], now.UTC().Format("20060102")...))
}
