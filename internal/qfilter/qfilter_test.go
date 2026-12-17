package qfilter

import (
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	q, f := Parse("hello from:me since:2026-01-02 world before:2026-02-01 since:bad", time.UTC)
	if q != "hello world since:bad" || !f.Mine || f.Theirs || !f.Active() {
		t.Fatal(q, f)
	}
	day := func(s string) time.Time { t, _ := time.Parse("2006-01-02", s); return t }
	if !f.Match(true, day("2026-01-15")) || f.Match(false, day("2026-01-15")) {
		t.Fatal("direction")
	}
	if f.Match(true, day("2026-01-01")) || f.Match(true, day("2026-02-01")) || !f.Match(true, day("2026-01-02")) {
		t.Fatal("dates")
	}
}

func TestBothDirectionsAndEmpty(t *testing.T) {
	q, f := Parse("x FROM:ME from:them", time.UTC)
	if q != "x" || f.Active() {
		t.Fatal(q, f)
	}
	if q, f = Parse("", time.UTC); q != "" || f.Active() {
		t.Fatal("empty")
	}
}
