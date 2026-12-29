package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dwaalspoor-vpn/internal/config"
	"dwaalspoor-vpn/internal/control"
	"dwaalspoor-vpn/internal/i18n"
	"dwaalspoor-vpn/internal/logx"
)

type client struct{ base, token string }

// down means that no node is running with this data directory.
type down struct{}

func (down) Error() string { return i18n.T("msg.notrunning") }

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
	res, err := (&http.Client{Timeout: 100 * time.Second, Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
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
