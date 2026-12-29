package control

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestThemes(t *testing.T) {
	var said []string
	warn := func(f string, a ...any) { said = append(said, f) }
	l := loadThemes(t.TempDir(), warn)
	if len(l) < 4 || len(said) > 0 {
		t.Fatal(len(l), said)
	}
	light, dark := 0, 0
	for _, f := range l {
		for _, v := range f.Variants {
			if v.Dark {
				dark++
			} else {
				light++
			}
			for _, on := range []string{"bg", "side"} { // WCAG AA: 4.5 for text, 3 for signs
				for role, min := range map[string]float64{"ink": 7, "ink2": 4.5, "good": 3, "warn": 3, "bad": 3} {
					if c := contrast(v.Colors[role], v.Colors[on]); c < min-0.01 {
						t.Errorf("%s-%s: %s on %s has contrast %.2f", f.ID, v.ID, role, on, c)
					}
				}
			}
			for _, c := range append([]string{v.Accents[0].Color}, v.Series...) {
				if x := contrast(c, v.Colors["side"]); x < 2.99 {
					t.Errorf("%s-%s: %s has contrast %.2f", f.ID, v.ID, c, x)
				}
			}
		}
	}
	if light < 3 || dark < 3 {
		t.Error("too little choice", light, dark)
	}
	// Every variable in the style sheet must exist: in a theme or in the sheet.
	css, _ := ui.ReadFile("ui/style.css")
	js, _ := ui.ReadFile("ui/app.js")
	all := string(themeCSS(l[:1])) + string(css)
	for _, m := range regexp.MustCompile(`var\((--[a-z0-9-]+)`).FindAllStringSubmatch(string(css)+string(js), -1) {
		if m[1] != "--accent" && m[1] != "--on-accent" && m[1] != "--series-" && m[1] != "--a-" && !strings.Contains(all, m[1]+":") {
			t.Error("unknown variable", m[1])
		}
	}
}

func TestOwnThemes(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "themes"), 0o700)
	nord, _ := ui.ReadFile("ui/themes/nord.json")
	put := func(name, s string) { os.WriteFile(filepath.Join(dir, "themes", name), []byte(s), 0o600) }
	put("mine.json", strings.Replace(string(nord), `"Nord"`, `"Mine"`, 1))
	put("nord.json", string(nord)) // must not replace the built-in one
	put("evil.json", strings.Replace(string(nord), "#eceff4", "red;}body{background:url(http://x)", 1))
	put("evil2.json", strings.Replace(string(nord), `"blue"`, `"x:red;}*{"`, 1))
	put("evil3.json", strings.Replace(string(nord), `"id": "light"`, `"id": "a]{}*{x"`, 1))
	put("short.json", strings.Replace(string(nord), `"bg": "#eceff4",`, ``, 1))
	n := 0
	l := loadThemes(dir, func(string, ...any) { n++ })
	if n != 5 || l[len(l)-1].Name != "Mine" {
		t.Fatal(n, l[len(l)-1].Name)
	}
	if css := string(themeCSS(l)); strings.Contains(css, "url") || strings.Count(css, "{") != strings.Count(css, "\n") {
		t.Fatal("unsafe css")
	}
}
