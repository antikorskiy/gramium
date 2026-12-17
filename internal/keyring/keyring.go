// Package keyring holds the current private key and recently retired ones.
// Retired keys are kept only as long as messages sealed to them can still arrive;
// after that they are deleted, which is what gives stored messages forward secrecy:
// a later compromise of the device cannot open ciphertext whose key is gone.
package keyring

import (
	"encoding/json"
	"errors"
	"time"
)

type retired struct {
	Key  []byte `json:"k"`
	Time int64  `json:"t"` // when it stopped being the current key
}

// Ring is the stored state.
type Ring struct {
	Current []byte    `json:"c"`
	Since   int64     `json:"s"` // when Current became current
	Old     []retired `json:"o,omitempty"`
}

// New starts a ring with key as the current key.
func New(key []byte, now time.Time) *Ring { return &Ring{Current: key, Since: now.Unix()} }

// Parse reads a stored ring. A bare key (older format) becomes a ring of one.
func Parse(stored string, legacy []byte, now time.Time) (*Ring, error) {
	if stored == "" {
		if len(legacy) == 0 {
			return nil, errors.New("no key")
		}
		return New(legacy, now), nil
	}
	var r Ring
	if err := json.Unmarshal([]byte(stored), &r); err != nil || len(r.Current) == 0 {
		return nil, errors.New("invalid key ring")
	}
	return &r, nil
}

// Encode serializes the ring.
func (r *Ring) Encode() string {
	data, _ := json.Marshal(r)
	return string(data)
}

// Rotate makes next current and retires the old current key.
func (r *Ring) Rotate(next []byte, now time.Time) {
	r.Old = append(r.Old, retired{Key: r.Current, Time: now.Unix()})
	r.Current, r.Since = next, now.Unix()
}

// Due reports whether the current key is older than every.
func (r *Ring) Due(now time.Time, every time.Duration) bool {
	return now.Sub(time.Unix(r.Since, 0)) >= every
}

// Prune deletes retired keys older than keep and reports how many it dropped.
func (r *Ring) Prune(now time.Time, keep time.Duration) int {
	kept := r.Old[:0]
	for _, o := range r.Old {
		if now.Sub(time.Unix(o.Time, 0)) < keep {
			kept = append(kept, o)
		}
	}
	dropped := len(r.Old) - len(kept)
	for i := len(kept); i < len(r.Old); i++ {
		r.Old[i] = retired{} // do not leave key bytes in the backing array
	}
	r.Old = kept
	return dropped
}

// Keys lists keys to try when opening a message: the current one first.
func (r *Ring) Keys() [][]byte {
	out := [][]byte{r.Current}
	for i := len(r.Old) - 1; i >= 0; i-- {
		out = append(out, r.Old[i].Key)
	}
	return out
}
