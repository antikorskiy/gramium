package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func key(t testing.TB) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(k ed25519.PrivateKey) []byte { return k.Public().(ed25519.PublicKey) }

func TestMove(t *testing.T) {
	now := time.Now()
	a, b := key(t), key(t)
	m, err := NewMove(a, b, now)
	if err != nil || m.Verify(now) != nil {
		t.Fatal(err, m.Verify(now))
	}
	data, _ := m.Marshal()
	if len(data) > MaxSize {
		t.Fatal("encoded move too large", len(data))
	}
	back, err := Parse(data)
	if err != nil || back.Verify(now) != nil {
		t.Fatal(err)
	}
	if _, err := NewMove(a, a, now); err == nil {
		t.Fatal("move to itself")
	}

	// Each part is covered by the signatures.
	for name, mutate := range map[string]func(*Move){
		"time":    func(m *Move) { m.Time++ },
		"new":     func(m *Move) { m.New = pub(key(t)) },
		"old":     func(m *Move) { m.Old = pub(key(t)) },
		"sigold":  func(m *Move) { m.SigOld[0] ^= 1 },
		"signew":  func(m *Move) { m.SigNew[0] ^= 1 },
		"swapped": func(m *Move) { m.SigOld, m.SigNew = m.SigNew, m.SigOld },
		"short":   func(m *Move) { m.Old = m.Old[:10] },
	} {
		c := m
		c.Old, c.New = append([]byte(nil), m.Old...), append([]byte(nil), m.New...)
		c.SigOld, c.SigNew = append([]byte(nil), m.SigOld...), append([]byte(nil), m.SigNew...)
		mutate(&c)
		if c.Verify(now) == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// One key alone cannot move: the thief of the old key cannot choose a new key without it.
	thief := key(t)
	forged := Move{Old: pub(a), New: pub(thief), Time: now.Unix()}
	forged.SigOld = ed25519.Sign(a, payload(forged.Old, forged.New, forged.Time))
	forged.SigNew = ed25519.Sign(a, payload(forged.Old, forged.New, forged.Time)) // not the new key
	if forged.Verify(now) == nil {
		t.Fatal("accepted a move not signed by the new key")
	}

	// Age and future.
	if m.Verify(now.Add(MaxAge+time.Hour)) == nil {
		t.Fatal("old move accepted")
	}
	if m.Verify(now.Add(-48*time.Hour)) == nil {
		t.Fatal("move from the future accepted")
	}
}

func TestParseLimits(t *testing.T) {
	if _, err := Parse(make([]byte, MaxSize+1)); err == nil {
		t.Fatal("large input")
	}
	for _, bad := range []string{``, `{}x`, `{"old":"AA","extra":1}`, `[]`, `{"old":1}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFollow(t *testing.T) {
	now := time.Now()
	a, b, c, d := key(t), key(t), key(t), key(t)
	ab, _ := NewMove(a, b, now)
	bc, _ := NewMove(b, c, now)
	other, _ := NewMove(d, a, now)

	// Order does not matter, unrelated moves are ignored.
	got, err := Follow(pub(a), []Move{other, bc, ab}, now)
	if err != nil || string(got) != string(pub(c)) {
		t.Fatal(err)
	}
	if got, err := Follow(pub(c), []Move{ab, bc}, now); err != nil || string(got) != string(pub(c)) {
		t.Fatal("end of chain", err)
	}
	// Two different moves from one key are refused: the owner of a key forked the chain.
	ad, _ := NewMove(a, d, now)
	if _, err := Follow(pub(a), []Move{ab, ad}, now); err == nil {
		t.Fatal("fork accepted")
	}
	// A loop is refused.
	ba, _ := NewMove(b, a, now)
	if _, err := Follow(pub(a), []Move{ab, ba}, now); err == nil {
		t.Fatal("loop accepted")
	}
	// An expired move is ignored.
	old, _ := NewMove(a, b, now.Add(-MaxAge-time.Hour))
	if got, _ := Follow(pub(a), []Move{old}, now); string(got) != string(pub(a)) {
		t.Fatal("expired move followed")
	}
	// A long chain stops.
	keys := []ed25519.PrivateKey{key(t)}
	var chain []Move
	for i := 0; i < MaxHops+1; i++ {
		keys = append(keys, key(t))
		m, _ := NewMove(keys[i], keys[i+1], now)
		chain = append(chain, m)
	}
	if _, err := Follow(pub(keys[0]), chain, now); err == nil {
		t.Fatal("too long chain accepted")
	}
}

func FuzzParse(f *testing.F) {
	k1, k2 := key(f), key(f)
	m, _ := NewMove(k1, k2, time.Now())
	data, _ := m.Marshal()
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		if m, err := Parse(data); err == nil {
			m.Verify(time.Now())
		}
	})
}
