package tunnel

import (
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	var h Health
	now := time.Unix(1_800_000_000, 0)
	for m := range 180 { // three hours, one good test a minute, and every tenth gets lost
		h.add(now.Add(time.Duration(m)*time.Minute), m%10 != 0)
	}
	end := now.Add(179 * time.Minute)
	if ok, lost := h.Hour(end); ok+lost < 60 || ok+lost > 65 || lost < 6 || lost > 7 {
		t.Fatal("last hour", ok, lost)
	}
	if ok, lost := h.Hour(end.Add(30 * time.Minute)); ok+lost < 30 || ok+lost > 35 {
		t.Fatal("half an hour later", ok, lost)
	}
	if ok, lost := h.Hour(end.Add(2 * time.Hour)); ok+lost != 0 {
		t.Fatal("old tests still count", ok, lost)
	}
}
