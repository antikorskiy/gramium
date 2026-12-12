package safe

import (
	"sync"
	"time"
)

// RateLimiter allows at most Max events per key within Window.
type RateLimiter struct {
	Max    int
	Window time.Duration

	mu   sync.Mutex
	hits map[string][]time.Time
}

// Allow records an event for key and reports whether it is within the limit.
func (r *RateLimiter) Allow(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hits == nil {
		r.hits = make(map[string][]time.Time)
	}
	// Drop idle keys so that many one-off peers cannot grow the map forever.
	if len(r.hits) > 1024 {
		for k, v := range r.hits {
			if now.Sub(v[len(v)-1]) >= r.Window {
				delete(r.hits, k)
			}
		}
	}
	recent := r.hits[key][:0]
	for _, t := range r.hits[key] {
		if now.Sub(t) < r.Window {
			recent = append(recent, t)
		}
	}
	ok := len(recent) < r.Max
	if ok {
		recent = append(recent, now)
	}
	r.hits[key] = recent
	return ok
}
