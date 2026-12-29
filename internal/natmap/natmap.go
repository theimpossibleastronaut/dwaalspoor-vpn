// Package natmap asks the home router for a port mapping, with UPnP IGD and
// NAT-PMP. Answers come from the local network and are not trusted: sizes are
// limited and we only talk to the private address that answered.
package natmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const lease = 3600 // seconds; renew well before

type Mapping struct {
	External netip.AddrPort
	Method   string
	release  func()
}

func (m *Mapping) Release() {
	if m != nil && m.release != nil {
		m.release()
	}
}

// Map tries both protocols at the same time and returns the first success.
func Map(ctx context.Context, port int) (*Mapping, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	type res struct {
		m   *Mapping
		err error
	}
	ch := make(chan res, 2)
	go func() { m, err := upnp(ctx, "239.255.255.250:1900", port); ch <- res{m, err} }()
	go func() { m, err := natpmp(ctx, port); ch <- res{m, err} }()
	var errs []error
	for range 2 {
		r := <-ch
		if r.err == nil {
			return r.m, nil
		}
		errs = append(errs, r.err)
	}
	return nil, errors.Join(errs...)
}

// ---------------------------------------------------------------- UPnP IGD

func upnp(ctx context.Context, ssdp string, port int) (*Mapping, error) {
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer c.Close()
	to, err := net.ResolveUDPAddr("udp4", ssdp)
	if err != nil {
		return nil, err
	}
	for _, st := range []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"} {
		fmt.Fprintf(writerTo{c, to}, "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", st)
	}
	b := make([]byte, 2048)
	last := errors.New("upnp: no router answered")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	tried := map[string]bool{}
	for {
		n, from, err := c.ReadFrom(b)
		if err != nil {
			return nil, last
		}
		r, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b[:n])), nil)
		if err != nil {
			continue
		}
		loc := r.Header.Get("Location")
		if tried[loc] {
			continue
		}
		tried[loc] = true
		m, err := igd(ctx, loc, from.(*net.UDPAddr).IP, port)
		if err == nil {
			return m, nil
		}
		last = err
	}
}

type writerTo struct {
	c net.PacketConn
	a net.Addr
}

func (w writerTo) Write(b []byte) (int, error) { return w.c.WriteTo(b, w.a) }

type xmlDevice struct {
	Services []struct {
		Type string `xml:"serviceType"`
		URL  string `xml:"controlURL"`
	} `xml:"serviceList>service"`
	Devices []xmlDevice `xml:"deviceList>device"`
}

var client = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("upnp: no redirects") }}

func igd(ctx context.Context, loc string, from net.IP, port int) (*Mapping, error) {
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "http" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).Equal(from) || !(from.IsPrivate() || from.IsLoopback()) {
		return nil, errors.New("upnp: suspicious answer ignored")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	r, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	var root struct {
		Device xmlDevice `xml:"device"`
	}
	if err := xml.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&root); err != nil {
		return nil, err
	}
	var typ, ctl string
	var walk func(d xmlDevice, depth int)
	walk = func(d xmlDevice, depth int) {
		for _, s := range d.Services {
			if strings.Contains(s.Type, ":WANIPConnection:") || strings.Contains(s.Type, ":WANPPPConnection:") && typ == "" {
				typ, ctl = s.Type, s.URL
			}
		}
		if depth < 5 {
			for _, x := range d.Devices {
				walk(x, depth+1)
			}
		}
	}
	walk(root.Device, 0)
	cu, err := u.Parse(ctl)
	if typ == "" || err != nil || cu.Host != u.Host {
		return nil, errors.New("upnp: router has no port mapping service")
	}
	local, err := localIP(u.Host)
	if err != nil {
		return nil, err
	}
	call := func(ctx context.Context, action, args string) (string, error) {
		body := fmt.Sprintf(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`, action, typ, args, action)
		req, _ := http.NewRequestWithContext(ctx, "POST", cu.String(), strings.NewReader(body))
		req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
		req.Header["SOAPAction"] = []string{`"` + typ + "#" + action + `"`}
		r, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if r.StatusCode != 200 {
			return "", fmt.Errorf("upnp: %s failed: %s", action, between(string(b), "<errorCode>", "</errorCode>"))
		}
		return string(b), nil
	}
	add := func(secs int) error {
		_, err := call(ctx, "AddPortMapping", fmt.Sprintf("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>udp %d</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration>", port, port, local, port, secs))
		return err
	}
	if err := add(lease); err != nil {
		if !strings.HasSuffix(err.Error(), " 725") && !strings.HasSuffix(err.Error(), " 402") {
			return nil, err
		}
		if err := add(0); err != nil { // router only supports permanent mappings
			return nil, err
		}
	}
	out, err := call(ctx, "GetExternalIPAddress", "")
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(between(out, "<NewExternalIPAddress>", "</NewExternalIPAddress>")))
	if err != nil {
		return nil, errors.New("upnp: router does not know its own address")
	}
	return &Mapping{External: netip.AddrPortFrom(ip, uint16(port)), Method: "UPnP", release: func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		call(ctx, "DeletePortMapping", fmt.Sprintf("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>UDP</NewProtocol>", port))
	}}, nil
}

func between(s, a, b string) string {
	_, s, _ = strings.Cut(s, a)
	s, _, _ = strings.Cut(s, b)
	return s
}

func localIP(host string) (string, error) {
	c, err := net.Dial("udp4", host)
	if err != nil {
		return "", err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String(), nil
}

// ----------------------------------------------------------------- NAT-PMP

// natpmp (RFC 6886) asks the most likely gateway: the first address of the
// subnet our default route uses.
func natpmp(ctx context.Context, port int) (*Mapping, error) {
	ip, err := localIP("192.0.2.1:9") // no packet is sent, only a route lookup
	if err != nil {
		return nil, err
	}
	a := netip.MustParseAddr(ip)
	if !a.IsPrivate() {
		return nil, errors.New("nat-pmp: not behind a home router")
	}
	g := a.As4()
	g[3] = 1
	return pmp(ctx, netip.AddrPortFrom(netip.AddrFrom4(g), 5351).String(), port)
}

func pmp(ctx context.Context, gw string, port int) (*Mapping, error) {
	ask := func(req []byte, size int) ([]byte, error) {
		c, err := net.Dial("udp4", gw)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		b := make([]byte, 64)
		for i := range 4 {
			c.Write(req)
			c.SetReadDeadline(time.Now().Add(250 * time.Millisecond << i))
			n, err := c.Read(b)
			if err == nil && n >= size && b[1] == req[1]|128 {
				if code := binary.BigEndian.Uint16(b[2:]); code != 0 {
					return nil, fmt.Errorf("nat-pmp: refused (%d)", code)
				}
				return b[:n], nil
			}
		}
		return nil, errors.New("nat-pmp: no answer")
	}
	req := func(secs uint32) []byte {
		b := []byte{0, 1, 0, 0}
		b = binary.BigEndian.AppendUint16(b, uint16(port))
		b = binary.BigEndian.AppendUint16(b, uint16(port))
		return binary.BigEndian.AppendUint32(b, secs)
	}
	e, err := ask([]byte{0, 0}, 12)
	if err != nil {
		return nil, err
	}
	m, err := ask(req(lease), 16)
	if err != nil {
		return nil, err
	}
	if m[0] != 0 || binary.BigEndian.Uint16(m[8:]) != uint16(port) || binary.BigEndian.Uint16(m[10:]) == 0 {
		return nil, errors.New("nat-pmp: an answer to another question")
	}
	return &Mapping{External: netip.AddrPortFrom(netip.AddrFrom4([4]byte(e[8:12])), binary.BigEndian.Uint16(m[10:])), Method: "NAT-PMP",
		release: func() { ask(req(0), 16) }}, nil
}
