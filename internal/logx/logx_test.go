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
