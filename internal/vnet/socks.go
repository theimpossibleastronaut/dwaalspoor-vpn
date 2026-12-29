package vnet

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"
)

// serveSOCKS offers SOCKS5 (RFC 1928, CONNECT only) on a loopback address.
// Names are always resolved inside the overlay, so there is no DNS leak.
func (n *Net) serveSOCKS(at string) error {
	l, err := net.Listen("tcp", at)
	if err != nil {
		return err
	}
	n.socks = l
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go n.socksConn(c)
		}
	}()
	return nil
}

func (n *Net) socksConn(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	b := make([]byte, 262)
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, b[:b[1]]); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	if _, err := io.ReadFull(c, b[:4]); err != nil || b[0] != 5 {
		return
	}
	cmd, typ := b[1], b[3]
	var host string
	switch typ {
	case 1, 4:
		l := 4
		if typ == 4 {
			l = 16
		}
		if _, err := io.ReadFull(c, b[:l]); err != nil {
			return
		}
		a, _ := netip.AddrFromSlice(b[:l])
		host = a.String()
	case 3:
		if _, err := io.ReadFull(c, b[:1]); err != nil {
			return
		}
		l := int(b[0])
		if _, err := io.ReadFull(c, b[:l]); err != nil {
			return
		}
		host = string(b[:l])
	default:
		return
	}
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(b)
	reply := func(code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if cmd != 1 {
		reply(7)
		return
	}
	c.SetDeadline(time.Time{})
	ctx, cancel := context.WithTimeout(n.ctx, 60*time.Second)
	out, err := n.Dial(ctx, host, port)
	cancel()
	if err != nil {
		n.o.Log.Debug("socks", "%s: %v", host, err)
		reply(4)
		return
	}
	defer out.Close()
	reply(0)
	splice(c, out)
}
