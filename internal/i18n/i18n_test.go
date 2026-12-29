package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestComplete(t *testing.T) {
	verbs := regexp.MustCompile(`%[.0-9]*[sdfv]`)
	for _, l := range Languages[1:] {
		for k, v := range tables["en"] {
			o, ok := tables[l][k]
			if !ok {
				t.Errorf("%s: %s is missing", l, k)
			}
			if a, b := verbs.FindAllString(v, -1), verbs.FindAllString(o, -1); strings.Join(a, "") != strings.Join(b, "") {
				t.Errorf("%s: %s has other placeholders: %v %v", l, k, a, b)
			}
		}
		if len(tables[l]) != len(tables["en"]) {
			t.Errorf("%s has %d keys, en has %d", l, len(tables[l]), len(tables["en"]))
		}
	}
}

// Every key in the code must exist, and every key must be used somewhere.
func TestKeysMatchCode(t *testing.T) {
	var src strings.Builder
	for _, g := range []string{"../cli/*.go", "../control/ui/app.js", "../../cmd/*/*.go"} {
		fs, _ := filepath.Glob(g)
		for _, f := range fs {
			b, _ := os.ReadFile(f)
			src.Write(b)
		}
	}
	code := src.String()
	var node strings.Builder // the errors that the node can give
	fs, _ := filepath.Glob("../*/*.go")
	for _, f := range fs {
		b, _ := os.ReadFile(f)
		node.Write(b)
	}
	for k, v := range tables["en"] {
		if strings.HasPrefix(k, "err.") && !strings.Contains(node.String(), `errors.New("`+v+`")`) {
			t.Errorf("%s: no error has the text %q", k, v)
		}
	}
	for _, m := range regexp.MustCompile(`\b[tT]\(["']([a-z]+\.[a-z0-9.]+)["'][,)]`).FindAllStringSubmatch(code, -1) {
		if _, ok := tables["en"][m[1]]; !ok {
			t.Errorf("%s is used but does not exist", m[1])
		}
	}
	for k := range tables["en"] {
		last := k[strings.LastIndexByte(k, '.')+1:]
		if !strings.Contains(code, k) && !strings.Contains(code, "'"+last+"'") && !strings.HasPrefix(k, "st.") && !strings.HasPrefix(k, "ui.") && !strings.HasPrefix(k, "cmd.") && !strings.HasPrefix(k, "problem.") && !strings.HasPrefix(k, "err.") && !strings.HasPrefix(k, "audit.") && !strings.HasPrefix(k, "integ.") && !strings.HasPrefix(k, "leak.") && !strings.HasPrefix(k, "vpn.no.") {
			t.Errorf("%s is never used", k)
		}
	}
}
