package natmap

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A pretend home router that speaks UPnP, and refuses leases with an end date.
func TestUPnP(t *testing.T) {
	var mapped, deleted bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/d.xml" {
			fmt.Fprint(w, `<root><device><deviceList><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		switch a := r.Header.Get("SOAPAction"); {
		case strings.Contains(a, "AddPort"):
			if !strings.Contains(string(b), "<NewLeaseDuration>0<") {
				w.WriteHeader(500)
				fmt.Fprint(w, "<errorCode>725</errorCode>")
				return
			}
			mapped = strings.Contains(string(b), "<NewInternalClient>127.0.0.1<") && strings.Contains(string(b), "<NewInternalPort>4242<")
		case strings.Contains(a, "GetExternal"):
			fmt.Fprint(w, "<NewExternalIPAddress>93.184.216.34</NewExternalIPAddress>")
		case strings.Contains(a, "Delete"):
			deleted = true
		}
	}))
	defer srv.Close()
	ssdp := func(loc string) string {
		c, _ := net.ListenPacket("udp4", "127.0.0.1:0")
		t.Cleanup(func() { c.Close() })
		go func() {
			b := make([]byte, 2048)
			for {
				_, a, err := c.ReadFrom(b)
				if err != nil {
					return
				}
				fmt.Fprintf(writerTo{c, a}, "HTTP/1.1 200 OK\r\nLOCATION: %s\r\nST: x\r\n\r\n", loc)
			}
		}()
		return c.LocalAddr().String()
	}
	m, err := upnp(context.Background(), ssdp(srv.URL+"/d.xml"), 4242)
	if err != nil || !mapped || m.External.String() != "93.184.216.34:4242" {
		t.Fatal(m, err, mapped)
	}
	if m.Release(); !deleted {
		t.Fatal("mapping not removed")
	}
	// An answer that sends us to another machine is an attack (SSRF).
	if _, err := upnp(context.Background(), ssdp("http://169.254.169.254/latest"), 4242); err == nil || !strings.Contains(err.Error(), "suspicious") {
		t.Fatal("followed a foreign address:", err)
	}
}

func TestNATPMP(t *testing.T) {
	c, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer c.Close()
	go func() {
		b := make([]byte, 64)
		for {
			n, a, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			r := make([]byte, 16)
			r[1] = b[1] | 128
			if n == 2 {
				copy(r[8:], []byte{93, 184, 216, 34})
				c.WriteTo(r[:12], a)
			} else {
				copy(r[8:], b[4:6])
				binary.BigEndian.PutUint16(r[10:], 5555)
				c.WriteTo(r, a)
			}
		}
	}()
	m, err := pmp(context.Background(), c.LocalAddr().String(), 4242)
	if err != nil || m.External.String() != "93.184.216.34:5555" {
		t.Fatal(m, err)
	}
}
