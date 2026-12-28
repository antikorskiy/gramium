// Package identity holds the signed record of a key rotation: the old key and the new key
// each sign "old moves to new", so a contact who trusts the old key can follow to the new one,
// and nobody can move a key they do not hold both halves of.
//
// The record proves continuity of the key, not that the old key was safe. A contact who needs
// more than that must compare safety numbers again after a move.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	domain = "gramium identity move v1\x00"
	// MaxAge is how long a move notice stays acceptable after it was signed.
	MaxAge = 180 * 24 * time.Hour
	// MaxHops bounds a chain of moves.
	MaxHops = 8
	// MaxSize bounds an encoded move.
	MaxSize = 512
	skew    = 24 * time.Hour
)

// Move says that Old is replaced by New. Both keys signed it.
type Move struct {
	Old    []byte `json:"old"`
	New    []byte `json:"new"`
	Time   int64  `json:"time"`
	SigOld []byte `json:"sig_old"`
	SigNew []byte `json:"sig_new"`
}

func payload(old, next []byte, t int64) []byte {
	out := make([]byte, 0, len(domain)+len(old)+len(next)+8)
	out = append(out, domain...)
	out = append(out, old...)
	out = append(out, next...)
	return binary.BigEndian.AppendUint64(out, uint64(t))
}

// NewMove signs a move with both private keys.
func NewMove(oldKey, newKey ed25519.PrivateKey, now time.Time) (Move, error) {
	if len(oldKey) != ed25519.PrivateKeySize || len(newKey) != ed25519.PrivateKeySize {
		return Move{}, errors.New("bad key")
	}
	oldPub := oldKey.Public().(ed25519.PublicKey)
	newPub := newKey.Public().(ed25519.PublicKey)
	if bytes.Equal(oldPub, newPub) {
		return Move{}, errors.New("the new key must differ from the old one")
	}
	m := Move{Old: oldPub, New: newPub, Time: now.Unix()}
	msg := payload(m.Old, m.New, m.Time)
	m.SigOld = ed25519.Sign(oldKey, msg)
	m.SigNew = ed25519.Sign(newKey, msg)
	return m, nil
}

// Verify checks both signatures and the age. A move from the future is refused.
func (m Move) Verify(now time.Time) error {
	if len(m.Old) != ed25519.PublicKeySize || len(m.New) != ed25519.PublicKeySize ||
		len(m.SigOld) != ed25519.SignatureSize || len(m.SigNew) != ed25519.SignatureSize {
		return errors.New("malformed move")
	}
	if bytes.Equal(m.Old, m.New) {
		return errors.New("a key cannot move to itself")
	}
	t := time.Unix(m.Time, 0)
	if t.After(now.Add(skew)) {
		return errors.New("the move is dated in the future")
	}
	if now.Sub(t) > MaxAge {
		return errors.New("the move is too old")
	}
	msg := payload(m.Old, m.New, m.Time)
	if !ed25519.Verify(m.Old, msg, m.SigOld) || !ed25519.Verify(m.New, msg, m.SigNew) {
		return errors.New("bad signature")
	}
	return nil
}

// Marshal encodes the move.
func (m Move) Marshal() ([]byte, error) { return json.Marshal(m) }

// Parse decodes a move without checking it: call Verify.
func Parse(data []byte) (Move, error) {
	var m Move
	if len(data) > MaxSize {
		return m, errors.New("move too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return m, errors.New("trailing data")
	}
	return m, nil
}

// Follow walks verified moves from start and returns the key at the end of the chain.
// Moves are used in the order that connects them; unrelated moves are ignored. It stops at
// MaxHops and refuses a cycle.
func Follow(start []byte, moves []Move, now time.Time) ([]byte, error) {
	current := append([]byte(nil), start...)
	seen := map[string]bool{string(current): true}
	for hop := 0; hop < MaxHops; hop++ {
		var next *Move
		for i := range moves {
			if bytes.Equal(moves[i].Old, current) && moves[i].Verify(now) == nil {
				if next != nil && !bytes.Equal(next.New, moves[i].New) {
					return nil, errors.New("two different moves from the same key")
				}
				next = &moves[i]
			}
		}
		if next == nil {
			return current, nil
		}
		if seen[string(next.New)] {
			return nil, errors.New("the chain of moves loops")
		}
		seen[string(next.New)] = true
		current = append([]byte(nil), next.New...)
	}
	return nil, errors.New("the chain of moves is too long")
}
