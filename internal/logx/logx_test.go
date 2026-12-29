package logx

import (
	"strings"
	"testing"
)

// A stranger chooses the text of some errors. It must not remove or add a line.
func TestOneLine(t *testing.T) {
	var b strings.Builder
	l := New(&b, Debug, false)
	l.Warn("link", "refused: %s", "bye\x1b[2K\r\n12:00:00 info  node     all is well\x9b1A\u202e")
	if s := b.String(); strings.Count(s, "\n") != 1 || strings.ContainsAny(s, "\x1b\r\u202e") || !strings.Contains(s, "all is well") {
		t.Errorf("%q", s)
	}
	if s := "é ↓ 日本 \u00a0 \U0001F600"; OneLine(s) != s {
		t.Error("damages ordinary text")
	}
}

func TestRedacted(t *testing.T) {
	h := strings.Repeat("abcdefgh234567", 4)[:52]
	for in, want := range map[string]string{
		"from 203.0.113.5:4567, closed":             "from [ip], closed",
		"at [2001:db8::7]:4567: refused":            "at [[ip]]:4567: refused",
		"at ::1 and fe80::1, fd5a:1:2:3:4:5:6:7.":   "at [ip] and [ip], [ip].",
		"net 2001:db8::":                            "net [ip]",
		"Marty.dwaalspoor and " + h + ".dwaalspoor": "[name].dwaalspoor and [name].dwaalspoor",
		"router " + h + " is gone":                  "router [hash] is gone",
		"at 12:30:15 the port was 80: ok":           "at 12:30:15 the port was 80: ok",
	} {
		if got := redacted(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
