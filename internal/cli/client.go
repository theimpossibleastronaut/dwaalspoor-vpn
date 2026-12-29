package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/control"
	"dwaalspoor-vpn/internal/cryptox"
	"dwaalspoor-vpn/internal/i18n"
	"dwaalspoor-vpn/internal/logx"
)

type client struct{ base, token string }

// down means that no node is running with this data directory.
type down struct{}

func (down) Error() string { return i18n.T("msg.notrunning") }

// impostor means that something else listens on our port.
type impostor struct{ at string }

func (i impostor) Error() string { return i18n.T("msg.impostor", i.at) }

// trusted makes an HTTP client that sends a token only to a node that knows it
// already. See control.Proof. Every connection proves it for itself.
func trusted(token string) *http.Client {
	return &http.Client{Timeout: 100 * time.Second, Transport: &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		nonce := hex.EncodeToString(cryptox.Random(32))
		id, want := control.Proof(token, nonce)
		c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "GET /api/proof?id=%s&nonce=%s HTTP/1.1\r\nHost: %s\r\n\r\n", id, nonce, addr)
		// Nothing is asked after this, so there is nothing behind the answer.
		r, err := http.ReadResponse(bufio.NewReader(io.LimitReader(c, 16<<10)), nil)
		if err == nil {
			var b []byte
			if b, err = io.ReadAll(r.Body); err == nil && r.StatusCode == http.StatusOK && !r.Close && hmac.Equal(b, []byte(want)) {
				return c, c.SetDeadline(time.Time{})
			}
		}
		c.Close()
		return nil, impostor{addr}
	}}}
}

func readToken(dir, file string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, file))
	return strings.TrimSpace(string(b)), err
}

func connect(dir string) (*client, error) {
	c, err := config.Load(dir)
	if err != nil {
		return nil, err
	}
	t, err := readToken(dir, control.AdminFile)
	if err != nil {
		return nil, down{}
	}
	return &client{"http://" + c.Control.Listen, t}, nil
}

func (c *client) do(method, path string, in, out any) error {
	var r io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept-Language", i18n.Current())
	res, err := trusted(c.token).Do(req)
	if i := (impostor{}); errors.As(err, &i) {
		return i
	} else if err != nil {
		return down{}
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return errors.New(res.Status)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// table prints aligned columns. The first row is the header.
func table(w io.Writer, rows [][]string) {
	var width []int
	for _, r := range rows {
		for i, c := range r {
			c = logx.OneLine(c)
			r[i] = c
			if i >= len(width) {
				width = append(width, 0)
			}
			width[i] = max(width[i], len([]rune(c)))
		}
	}
	for _, r := range rows {
		var b strings.Builder
		for i, c := range r {
			b.WriteString(c)
			if i < len(r)-1 {
				b.WriteString(strings.Repeat(" ", width[i]-len([]rune(c))+2))
			}
		}
		fmt.Fprintln(w, b.String())
	}
}

func bytesText(v float64) string {
	for _, u := range []string{"B", "kB", "MB", "GB", "TB"} {
		if v < 1000 || u == "TB" {
			if u == "B" {
				return fmt.Sprintf("%.0f %s", v, u)
			}
			return fmt.Sprintf("%.1f %s", v, u)
		}
		v /= 1000
	}
	return ""
}
