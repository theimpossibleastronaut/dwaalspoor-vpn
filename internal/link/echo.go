package link

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/limit"
	"dwaalspoor-vpn/internal/wire"

	"github.com/quic-go/quic-go"
)

// Echo answers the question "from which address do you see me?". Everybody may
// ask it, without a connection, so that a node can test what the outside world
// sees of ordinary programs on its computer. It is the same idea as STUN, but
// then without a company in the middle.
//
// The answer is as long as the question. So there is nothing to gain by asking
// with the address of somebody else.
const (
	echoSize = 64
	echoHead = 4 + 12 // mark and nonce
)

var echoAsk, echoAnswer = []byte{0, 'd', 'w', '?'}, []byte{0, 'd', 'w', '!'}

// strays reads what comes in on our port and is not QUIC.
func (t *Transport) strays(ctx context.Context, tr *quic.Transport) {
	b, room := make([]byte, 1500), limit.NewBucket(50, 100)
	for {
		n, from, err := tr.ReadNonQUICPacket(ctx, b)
		if err != nil {
			return
		}
		a, ok := addrOf(from)
		if n != echoSize || !ok || !bytes.HasPrefix(b, echoAsk) || !room.Allow(1) {
			continue // also the packets that open a NAT
		}
		if i := t.o.Info(); i == nil || !i.Has(wire.CapReachable) {
			continue // our address is not public, so do not confirm that we exist
		}
		out := make([]byte, 0, echoSize)
		out = append(append(out, echoAnswer...), b[4:echoHead]...)
		x := a.Addr().As16()
		out = append(out, x[:]...)
		tr.WriteTo(out[:echoSize], from)
	}
}

// AskEcho asks one node from which address it sees us. control decides how the
// socket travels: osnet.Control goes around our own tunnel, nil goes where every
// other program goes.
func AskEcho(ctx context.Context, to netip.AddrPort, control func(string, string, syscall.RawConn) error) (netip.Addr, error) {
	d := net.Dialer{Control: control}
	c, err := d.DialContext(ctx, "udp", to.String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	q := make([]byte, echoSize)
	copy(q, echoAsk)
	copy(q[4:], cryptox.Random(12))
	b := make([]byte, 1500)
	for range 3 {
		if _, err := c.Write(q); err != nil {
			return netip.Addr{}, err
		}
		c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		for {
			n, err := c.Read(b)
			if err != nil {
				break
			}
			if n == echoSize && bytes.HasPrefix(b, echoAnswer) && bytes.Equal(b[4:echoHead], q[4:echoHead]) {
				return netip.AddrFrom16([16]byte(b[echoHead : echoHead+16])).Unmap(), nil
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return netip.Addr{}, errors.New("no answer")
}
