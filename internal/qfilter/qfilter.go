// Package qfilter reads search filters out of a query: from:me, from:them,
// since:YYYY-MM-DD and before:YYYY-MM-DD. Other words stay in the query.
package qfilter

import (
	"strings"
	"time"
)

// Filter limits results by direction and date.
type Filter struct {
	Mine, Theirs  bool
	Since, Before time.Time // zero: no limit; Before is exclusive
}

// Active reports whether any filter is set.
func (f Filter) Active() bool {
	return f.Mine || f.Theirs || !f.Since.IsZero() || !f.Before.IsZero()
}

// Parse splits query into the remaining text and the filters. A word that looks like a
// filter but has an invalid value stays in the text.
func Parse(query string, loc *time.Location) (string, Filter) {
	var f Filter
	var rest []string
	for _, word := range strings.Fields(query) {
		lower := strings.ToLower(word)
		switch {
		case lower == "from:me":
			f.Mine = true
		case lower == "from:them":
			f.Theirs = true
		case strings.HasPrefix(lower, "since:"):
			if t, err := time.ParseInLocation("2006-01-02", lower[6:], loc); err == nil {
				f.Since = t
				continue
			}
			rest = append(rest, word)
		case strings.HasPrefix(lower, "before:"):
			if t, err := time.ParseInLocation("2006-01-02", lower[7:], loc); err == nil {
				f.Before = t
				continue
			}
			rest = append(rest, word)
		default:
			rest = append(rest, word)
		}
	}
	if f.Mine && f.Theirs { // both: no restriction
		f.Mine, f.Theirs = false, false
	}
	return strings.Join(rest, " "), f
}

// Match reports whether a message passes the filter.
func (f Filter) Match(outgoing bool, at time.Time) bool {
	if f.Mine && !outgoing || f.Theirs && outgoing {
		return false
	}
	if !f.Since.IsZero() && at.Before(f.Since) {
		return false
	}
	if !f.Before.IsZero() && !at.Before(f.Before) {
		return false
	}
	return true
}
