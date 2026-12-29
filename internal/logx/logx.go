// Package logx is a small logger. It writes to the terminal and, in batches,
// to the encrypted database. Addresses and names are removed by default: a log
// file should not become the weak spot of an anonymity network.
package logx

import (
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"

	"dwaalspoor-vpn/internal/store"
)

const (
	Debug = iota
	Info
	Warn
	Error
)

var names = []string{"debug", "info", "warn", "error"}

func ParseLevel(s string) int {
	for i, n := range names {
		if n == strings.ToLower(s) {
			return i
		}
	}
	return Info
}

type Logger struct {
	mu     sync.Mutex
	level  int
	redact bool
	out    io.Writer
	queue  []store.LogRow
	counts [4]uint64
	last   string
	repeat int
}

func New(out io.Writer, level int, redact bool) *Logger {
	return &Logger{out: out, level: level, redact: redact}
}

var (
	reIP   = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`)
	reIP6  = regexp.MustCompile(`[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*`)
	reName = regexp.MustCompile(`(?i)\b[a-z0-9.-]+\.dwaalspoor\b`)
	reHash = regexp.MustCompile(`(?i)\b[a-z2-7]{52}\b`)
)

func redacted(s string) string {
	s = reIP6.ReplaceAllStringFunc(s, func(x string) string {
		y := strings.TrimRight(x, ":.") // of the sentence
		if strings.HasSuffix(x, "::") {
			y = x
		}
		if _, err := netip.ParseAddr(y); err != nil {
			return x
		}
		return "[ip]" + x[len(y):]
	})
	return reHash.ReplaceAllString(reName.ReplaceAllString(reIP.ReplaceAllString(s, "[ip]"), "[name].dwaalspoor"), "[hash]")
}

// OneLine replaces everything that is not ordinary text. Strangers and agents
// choose a part of what we show, and a terminal obeys what is hidden in it: that
// could remove or invent a line.
func OneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsGraphic(r) {
			return r
		}
		return ' '
	}, s)
}

func (l *Logger) log(level int, area, format string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[level]++
	if level < l.level {
		return
	}
	msg := OneLine(fmt.Sprintf(format, a...))
	if l.redact {
		msg = redacted(msg)
	}
	if len(msg) > 500 {
		msg = msg[:500] + "…"
	}
	now := time.Now()
	if key := area + msg; key == l.last { // an attacker must not be able to flood the log
		if l.repeat++; l.repeat > 3 && l.repeat%1000 != 0 {
			return
		}
	} else {
		l.last, l.repeat = key, 0
	}
	fmt.Fprintf(l.out, "%s %-5s %-8s %s\n", now.Format("15:04:05"), names[level], area, msg)
	if len(l.queue) < 5000 {
		l.queue = append(l.queue, store.LogRow{Time: now, Level: level, Area: area, Msg: msg})
	}
}

func (l *Logger) Debug(area, f string, a ...any) { l.log(Debug, area, f, a...) }
func (l *Logger) Info(area, f string, a ...any)  { l.log(Info, area, f, a...) }
func (l *Logger) Warn(area, f string, a ...any)  { l.log(Warn, area, f, a...) }
func (l *Logger) Error(area, f string, a ...any) { l.log(Error, area, f, a...) }

// Survive is for "defer", in code that handles messages of strangers. It keeps
// the node running when such a message hits a mistake of ours. Without it, one bad
// packet that goes from node to node could stop the whole network.
func (l *Logger) Survive(area string) {
	if x := recover(); x != nil {
		l.Bug(area, x)
	}
}

// Bug records a mistake in our code, with the places where it happened.
func (l *Logger) Bug(area string, x any) {
	var at []string
	pc := make([]uintptr, 32)
	for f := runtime.CallersFrames(pc[:runtime.Callers(2, pc)]); len(at) < 6; {
		x, more := f.Next()
		if strings.HasPrefix(x.Function, "dwaalspoor-vpn/") && !strings.Contains(x.Function, "/logx.") {
			at = append(at, fmt.Sprintf("%s:%d", path.Base(x.File), x.Line))
		}
		if !more {
			break
		}
	}
	l.Error(area, "BUG, please report this: %v, at %s", x, strings.Join(at, " < "))
}

// Drain hands over the queued rows for storage.
func (l *Logger) Drain() []store.LogRow {
	l.mu.Lock()
	defer l.mu.Unlock()
	q := l.queue
	l.queue = nil
	return q
}
func (l *Logger) Counts() [4]uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.counts
}
