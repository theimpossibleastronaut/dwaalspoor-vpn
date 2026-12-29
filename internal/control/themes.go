package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A theme is only data: colours by role, never by name. The style sheet knows
// the roles, so a new theme needs no code. Built-in themes are in ui/themes;
// more can be added in the "themes" folder of the data directory.
//
// Everything that ends up in the CSS is checked against a strict pattern, so a
// theme from a stranger can be ugly, but it cannot do anything.
type family struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Source   string    `json:"source"`
	License  string    `json:"license"`
	Variants []variant `json:"variants"`
}

type variant struct {
	ID      string            `json:"id"`
	Name    string            `json:"name"`
	Dark    bool              `json:"dark"`
	Colors  map[string]string `json:"colors"`
	Accents []accent          `json:"accents"` // the first is the default
	Series  []string          `json:"series"`  // chart lines: down, up, relayed
}

type accent struct {
	Name  string `json:"name"`
	Color string `json:"color"`
}

// roles, from the back to the front.
var roles = []string{
	"bg", "side", // page; sidebar and cards
	"line", "edge", "track", // hairlines; borders of controls; a switch that is off
	"dim", "ink2", "ink", // decoration; secondary text; text
	"good", "warn", "bad", // state, always next to a word
}

var (
	reID  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	reHex = regexp.MustCompile(`^#[0-9a-f]{6}$`)
)

func parseTheme(id string, b []byte) (*family, error) {
	f := &family{}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(f); err != nil {
		return nil, err
	}
	f.ID = id
	name := func(s string) bool { return s != "" && len(s) <= 40 }
	if !reID.MatchString(id) || !name(f.Name) {
		return nil, errors.New("invalid file name or name")
	}
	if len(f.Variants) == 0 || len(f.Variants) > 12 {
		return nil, errors.New("1 to 12 variants are needed")
	}
	for i := range f.Variants {
		v := &f.Variants[i]
		if !reID.MatchString(v.ID) || !name(v.Name) {
			return nil, fmt.Errorf("variant %d: invalid id or name", i+1)
		}
		bad := func(what string) error { return fmt.Errorf("variant %s: %s", v.ID, what) }
		for _, r := range roles {
			if !reHex.MatchString(v.Colors[r]) {
				return nil, bad(fmt.Sprintf("colour %q must look like #1e1e2e", r))
			}
		}
		if len(v.Colors) != len(roles) {
			return nil, bad("unknown colour, known are " + strings.Join(roles, ", "))
		}
		if len(v.Accents) == 0 || len(v.Accents) > 20 {
			return nil, bad("1 to 20 accents are needed")
		}
		for _, a := range v.Accents {
			if !reID.MatchString(a.Name) || a.Name == "default" || !reHex.MatchString(a.Color) {
				return nil, bad("invalid accent " + strconv.Quote(a.Name))
			}
		}
		if len(v.Series) != 3 || slices.ContainsFunc(v.Series, func(c string) bool { return !reHex.MatchString(c) }) {
			return nil, bad("series needs three colours")
		}
	}
	return f, nil
}

// loadThemes reads the built-in themes and those of the user. A broken one is
// reported and skipped.
func loadThemes(dir string, warn func(string, ...any)) []*family {
	var out []*family
	builtin, _ := fs.Sub(ui, "ui/themes")
	for i, src := range []fs.FS{builtin, os.DirFS(filepath.Join(dir, "themes"))} {
		files, _ := fs.Glob(src, "*.json")
		for _, p := range files[:min(len(files), 50)] {
			id := strings.TrimSuffix(p, ".json")
			b, err := fs.ReadFile(src, p)
			if err == nil && len(b) > 64<<10 {
				err = errors.New("file too large")
			}
			if err == nil && slices.ContainsFunc(out, func(f *family) bool { return f.ID == id }) {
				err = errors.New("a theme with this file name exists already")
			}
			var f *family
			if err == nil {
				f, err = parseTheme(id, b)
			}
			if err != nil {
				warn("theme %s: %v", p, err)
				continue
			}
			if i == 1 {
				for _, v := range f.Variants {
					if c := contrast(v.Colors["ink2"], v.Colors["side"]); c < 4.5 {
						warn("theme %s, %s: text is hard to read, contrast %.1f, at least 4.5 is advised", p, v.ID, c)
					}
				}
			}
			out = append(out, f)
		}
	}
	return out
}

func themeCSS(l []*family) []byte {
	var b bytes.Buffer
	for _, f := range l {
		for _, v := range f.Variants {
			scheme := "light"
			if v.Dark {
				scheme = "dark"
			}
			fmt.Fprintf(&b, "[data-theme=%s-%s]{color-scheme:%s;", f.ID, v.ID, scheme)
			for _, r := range roles {
				fmt.Fprintf(&b, "--%s:%s;", r, v.Colors[r])
			}
			for i, c := range v.Series {
				fmt.Fprintf(&b, "--series-%d:%s;", i+1, c)
			}
			for i, a := range v.Accents {
				on := "#ffffff"
				if contrast(a.Color, "#11111b") > contrast(a.Color, on) {
					on = "#11111b"
				}
				fmt.Fprintf(&b, "--a-%s:%s;--on-%s:%s;", a.Name, a.Color, a.Name, on)
				if i == 0 {
					fmt.Fprintf(&b, "--a-default:%s;--on-default:%s;", a.Color, on)
				}
			}
			b.WriteString("}\n")
		}
	}
	return b.Bytes()
}

// contrast is the WCAG contrast ratio of two colours, 1 to 21.
func contrast(a, b string) float64 {
	lum := func(h string) float64 {
		v, _ := strconv.ParseUint(h[1:], 16, 32)
		f := func(c uint64) float64 {
			x := float64(c&255) / 255
			if x <= 0.04045 {
				return x / 12.92
			}
			return math.Pow((x+0.055)/1.055, 2.4)
		}
		return 0.2126*f(v>>16) + 0.7152*f(v>>8) + 0.0722*f(v)
	}
	x, y := lum(a), lum(b)
	return (max(x, y) + 0.05) / (min(x, y) + 0.05)
}
