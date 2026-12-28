package grouplog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"slices"
	"strconv"
	"testing"
)

type user struct {
	pub  []byte
	priv ed25519.PrivateKey
}

func newUser(t testing.TB) user {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return user{pub, priv}
}

func (u user) sign(m []byte) ([]byte, error) { return ed25519.Sign(u.priv, m), nil }

func do(t testing.TB, l *Log, u user, b Body) Event {
	t.Helper()
	e, err := l.Append(b, u.pub, u.sign)
	if err != nil {
		t.Fatal(b.Type, err)
	}
	return e
}

func denied(t *testing.T, l *Log, u user, b Body) {
	t.Helper()
	before := l.Len()
	if _, err := l.Append(b, u.pub, u.sign); err == nil || l.Len() != before {
		t.Fatal("accepted", b.Type)
	}
}

func clone(t testing.TB, l *Log) *Log {
	out := New()
	for _, e := range l.Missing(nil) {
		if _, err := out.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func merge(t testing.TB, into, from *Log) {
	for _, e := range from.Missing(nil) {
		if _, err := into.Add(e); err != nil {
			t.Fatal(err)
		}
	}
}

func texts(l *Log) []string {
	var out []string
	for _, e := range l.Entries() {
		if e.Type == Posted {
			out = append(out, e.Text)
		}
	}
	slices.Sort(out)
	return out
}

// group makes a log with an owner and members.
func group(t testing.TB, owner user, members ...user) *Log {
	l := New()
	do(t, l, owner, Body{Type: Created, Name: "team"})
	for _, m := range members {
		do(t, l, owner, Body{Type: Joined, Subject: m.pub})
	}
	return l
}

func TestPermissions(t *testing.T) {
	owner, admin, mod, bob, eve := newUser(t), newUser(t), newUser(t), newUser(t), newUser(t)
	l := group(t, owner, admin, mod, bob)
	do(t, l, owner, Body{Type: Ranked, Subject: admin.pub, Role: Admin})
	do(t, l, owner, Body{Type: Ranked, Subject: mod.pub, Role: Moderator})
	msg := do(t, l, bob, Body{Type: Posted, Text: "hello"})

	denied(t, l, eve, Body{Type: Posted, Text: "outsider"})
	denied(t, l, bob, Body{Type: Joined, Subject: eve.pub})
	denied(t, l, bob, Body{Type: Ranked, Subject: bob.pub, Role: Admin})
	denied(t, l, admin, Body{Type: Ranked, Subject: admin.pub, Role: Admin})
	denied(t, l, admin, Body{Type: Kicked, Subject: owner.pub})
	denied(t, l, mod, Body{Type: Kicked, Subject: bob.pub})
	denied(t, l, mod, Body{Type: Edited, Target: msg.ID(), Text: "forged"})
	denied(t, l, owner, Body{Type: Left})

	do(t, l, bob, Body{Type: Edited, Target: msg.ID(), Text: "hello!"})
	if got := texts(l); !slices.Equal(got, []string{"hello!"}) {
		t.Fatal(got)
	}
	do(t, l, mod, Body{Type: Deleted, Target: msg.ID()})
	if got := texts(l); len(got) != 0 {
		t.Fatal(got)
	}
	do(t, l, admin, Body{Type: Renamed, Name: "crew"})
	do(t, l, admin, Body{Type: Kicked, Subject: bob.pub})
	denied(t, l, bob, Body{Type: Posted, Text: "still here"})
	do(t, l, admin, Body{Type: Joined, Subject: bob.pub})
	do(t, l, bob, Body{Type: Posted, Text: "back"})
	if s := l.State(); s.Name != "crew" || s.Role(bob.pub) != Member || s.Role(admin.pub) != Admin || len(s.Members) != 4 {
		t.Fatal(s)
	}
}

// A removed member signs on top of old events, or acts before hearing of the removal.
func TestRevocationBeatsConcurrentEvents(t *testing.T) {
	owner, admin, bob, eve := newUser(t), newUser(t), newUser(t), newUser(t)
	l := group(t, owner, admin, bob)
	do(t, l, owner, Body{Type: Ranked, Subject: admin.pub, Role: Admin})
	do(t, l, bob, Body{Type: Posted, Text: "before"})
	old := clone(t, l)

	do(t, l, owner, Body{Type: Kicked, Subject: bob.pub})
	do(t, l, owner, Body{Type: Ranked, Subject: admin.pub, Role: Member})

	backdated := clone(t, old)
	do(t, backdated, bob, Body{Type: Posted, Text: "backdated"})
	do(t, backdated, admin, Body{Type: Joined, Subject: eve.pub})
	do(t, backdated, admin, Body{Type: Renamed, Name: "taken"})
	do(t, backdated, eve, Body{Type: Posted, Text: "from eve"})

	for _, pair := range [][2]*Log{{l, backdated}, {backdated, l}} {
		x := clone(t, pair[0])
		merge(t, x, pair[1])
		if got := texts(x); !slices.Equal(got, []string{"before"}) {
			t.Fatal(got)
		}
		s := x.State()
		if s.Name != "team" || s.Role(bob.pub) != None || s.Role(eve.pub) != None || s.Role(admin.pub) != Member {
			t.Fatal(s)
		}
	}
}

func TestForgery(t *testing.T) {
	owner, bob, eve := newUser(t), newUser(t), newUser(t)
	l := group(t, owner, bob)
	e := do(t, l, bob, Body{Type: Posted, Text: "real"})

	other := group(t, owner, bob)
	if _, err := other.Add(e); err == nil {
		t.Fatal("event moved to another group")
	}
	x := clone(t, l)
	x.dropLast()
	bad := Event{Body: slices.Clone(e.Body), Sig: slices.Clone(e.Sig)}
	bad.Sig[0] ^= 1
	if _, err := x.Add(bad); err == nil {
		t.Fatal("bad signature accepted")
	}
	var b Body
	if err := json.Unmarshal(e.Body, &b); err != nil {
		t.Fatal(err)
	}
	b.Author = eve.pub
	data, _ := json.Marshal(b)
	if _, err := x.Add(Event{Body: data, Sig: ed25519.Sign(eve.priv, append([]byte(domain), data...))}); err == nil {
		t.Fatal("outsider accepted")
	}
	if added, err := l.Add(e); added || err != nil {
		t.Fatal("replay", added, err)
	}
}

type replica struct {
	t testing.TB
	l *Log
}

func (r replica) Recent() []string { return r.l.Recent(HaveLimit) }
func (r replica) Buckets() []byte  { return r.l.Buckets() }
func (r replica) Missing(have []string, buckets []byte) []Event {
	return r.l.MissingFor(have, buckets)
}
func (r replica) Add(events []Event) error {
	for _, e := range events {
		if _, err := r.l.Add(e); err != nil {
			return err
		}
	}
	return nil
}

func session(t *testing.T, caller, server *Log) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan error, 1)
	go func() {
		defer b.Close()
		req, err := ReadRequest(b)
		if err == nil {
			err = Serve(b, req, replica{t, server}, func() {})
		}
		done <- err
	}()
	err := Call(a, Request{Op: OpSync, Group: caller.ID()}, replica{t, caller}, func() {})
	a.Close()
	if serveErr := <-done; err != nil || serveErr != nil {
		t.Fatal(err, serveErr)
	}
}

func TestSync(t *testing.T) {
	owner, bob := newUser(t), newUser(t)
	a := group(t, owner, bob)
	b := clone(t, a)
	for i := range HaveLimit + 100 {
		do(t, a, owner, Body{Type: Posted, Text: "a" + strconv.Itoa(i)})
	}
	do(t, b, bob, Body{Type: Posted, Text: "from bob"})
	session(t, b, a)
	if a.Len() != b.Len() || !slices.Equal(texts(a), texts(b)) {
		t.Fatal(a.Len(), b.Len())
	}
	// A newcomer gets the whole history.
	fresh := New()
	session(t, fresh, a)
	if fresh.Len() != a.Len() || fresh.ID() != a.ID() {
		t.Fatal(fresh.Len())
	}
}

func TestRemovalShowsNothingLater(t *testing.T) {
	owner, bob := newUser(t), newUser(t)
	l := group(t, owner, bob)
	do(t, l, owner, Body{Type: Kicked, Subject: bob.pub})
	do(t, l, owner, Body{Type: Posted, Text: "secret"})
	x := New()
	for _, e := range l.Removal(bob.pub) {
		if _, err := x.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	if x.State().Role(bob.pub) != None || len(texts(x)) != 0 {
		t.Fatal(x.State(), texts(x))
	}
}

func FuzzAdd(f *testing.F) {
	owner := newUser(f)
	l := group(f, owner)
	f.Add(do(f, l, owner, Body{Type: Posted, Text: "x"}).Body)
	f.Fuzz(func(t *testing.T, data []byte) {
		x := clone(t, l)
		x.Add(Event{Body: data, Sig: ed25519.Sign(owner.priv, append([]byte(domain), data...))})
		x.Entries()
	})
}

// Replicas whose recent events share nothing still converge, by the buckets.
func TestSyncByBuckets(t *testing.T) {
	owner, bob := newUser(t), newUser(t)
	a := group(t, owner, bob)
	b := clone(t, a)
	for i := range HaveLimit + 100 {
		do(t, b, bob, Body{Type: Posted, Text: "b" + strconv.Itoa(i)})
	}
	for i := range 20 {
		do(t, a, owner, Body{Type: Posted, Text: "a" + strconv.Itoa(i)})
	}
	// None of b's 500 newest events is known to a.
	for _, id := range b.Recent(HaveLimit) {
		if a.Has(id) {
			t.Fatal("test setup")
		}
	}
	session(t, b, a)
	if a.Len() != b.Len() || !slices.Equal(texts(a), texts(b)) {
		t.Fatal(a.Len(), b.Len())
	}
}

func channel(t testing.TB, owner user, members ...user) *Log {
	l := New()
	do(t, l, owner, Body{Type: Created, Name: "news", Kind: KindChannel})
	for _, m := range members {
		do(t, l, owner, Body{Type: Joined, Subject: m.pub})
	}
	return l
}

func TestChannelRights(t *testing.T) {
	owner, admin, editor, reader, stranger := newUser(t), newUser(t), newUser(t), newUser(t), newUser(t)
	l := channel(t, owner, admin, editor, reader)
	if !l.Channel() || !l.State().Channel {
		t.Fatal("not a channel")
	}
	do(t, l, owner, Body{Type: Ranked, Subject: admin.pub, Role: Admin})
	do(t, l, owner, Body{Type: Ranked, Subject: editor.pub, Role: Moderator})

	// Readers cannot post, edit or write a welcome; others can post.
	denied(t, l, reader, Body{Type: Posted, Text: "hi"})
	denied(t, l, reader, Body{Type: Welcome, Text: "x"})
	denied(t, l, stranger, Body{Type: Posted, Text: "hi"})
	denied(t, l, editor, Body{Type: Welcome, Text: "x"})
	post := do(t, l, editor, Body{Type: Posted, Text: "news"})
	do(t, l, admin, Body{Type: Posted, Text: "from admin"})
	do(t, l, owner, Body{Type: Posted, Text: "from owner"})
	denied(t, l, reader, Body{Type: Deleted, Target: post.ID()})
	do(t, l, editor, Body{Type: Edited, Target: post.ID(), Text: "news v2"})

	// Welcome text: latest wins, can be cleared, size limit.
	do(t, l, admin, Body{Type: Welcome, Text: "Welcome!"})
	if l.State().Welcome != "Welcome!" {
		t.Fatal(l.State().Welcome)
	}
	do(t, l, owner, Body{Type: Welcome, Text: ""})
	if l.State().Welcome != "" {
		t.Fatal("not cleared")
	}
	do(t, l, owner, Body{Type: Welcome, Text: "Hi"})
	denied(t, l, owner, Body{Type: Welcome, Text: string(make([]byte, MaxWelcome+1))})

	// The same events replicate to a fresh node with the same result.
	c := clone(t, l)
	if c.State().Welcome != "Hi" || !c.Channel() || len(texts(c)) != 3 {
		t.Fatal(c.State().Welcome, texts(c))
	}
}

func TestChannelDemotionVoidsPost(t *testing.T) {
	owner, editor := newUser(t), newUser(t)
	l := channel(t, owner, editor)
	do(t, l, owner, Body{Type: Ranked, Subject: editor.pub, Role: Moderator})
	a := clone(t, l)
	b := clone(t, l)
	do(t, a, editor, Body{Type: Posted, Text: "late"})                     // written concurrently...
	do(t, b, owner, Body{Type: Ranked, Subject: editor.pub, Role: Member}) // ...with the demotion
	merge(t, a, b)
	merge(t, b, a)
	for _, l := range []*Log{a, b} {
		if len(texts(l)) != 0 {
			t.Fatal("a post by a demoted editor survived", texts(l))
		}
	}
}

func TestChannelLimitAndPlainGroups(t *testing.T) {
	owner := newUser(t)
	l := channel(t, owner)
	for i := 0; i < MaxSubscribers-1; i++ {
		do(t, l, owner, Body{Type: Joined, Subject: newUser(t).pub})
	}
	denied(t, l, owner, Body{Type: Joined, Subject: newUser(t).pub})

	// A plain group is unchanged: members post, the limit stays 50.
	m := newUser(t)
	g := group(t, owner, m)
	do(t, g, m, Body{Type: Posted, Text: "ok"})
	if g.Channel() {
		t.Fatal("plain group is a channel")
	}
	// An unknown kind is refused.
	e := New()
	if _, err := e.Append(Body{Type: Created, Name: "x", Kind: "other"}, owner.pub, owner.sign); err == nil {
		t.Fatal("unknown kind accepted")
	}
}

func TestPoll(t *testing.T) {
	owner, a, b, stranger := newUser(t), newUser(t), newUser(t), newUser(t)
	l := group(t, owner, a, b)
	poll := do(t, l, owner, Body{Type: Polled, Text: "Lunch?", Options: []string{"pizza", "sushi", "salad"}})
	denied(t, l, owner, Body{Type: Polled, Text: "x", Options: []string{"only one"}})
	denied(t, l, owner, Body{Type: Polled, Text: "x", Options: []string{"same", "same"}})
	denied(t, l, owner, Body{Type: Polled, Text: "x", Options: []string{"a", ""}})
	denied(t, l, stranger, Body{Type: Voted, Target: poll.ID(), Choice: 0})
	denied(t, l, a, Body{Type: Voted, Target: poll.ID(), Choice: 3})
	denied(t, l, a, Body{Type: Voted, Target: poll.ID(), Choice: -1})
	denied(t, l, a, Body{Type: Voted, Target: "00", Choice: 0})
	do(t, l, a, Body{Type: Voted, Target: poll.ID(), Choice: 1})
	do(t, l, b, Body{Type: Voted, Target: poll.ID(), Choice: 1})
	do(t, l, owner, Body{Type: Voted, Target: poll.ID(), Choice: 2})
	if got := l.Votes(poll.ID()); !slices.Equal(got, []int{0, 2, 1}) {
		t.Fatal(got)
	}
	// A second vote replaces the first.
	do(t, l, b, Body{Type: Voted, Target: poll.ID(), Choice: 0})
	if got := l.Votes(poll.ID()); !slices.Equal(got, []int{1, 1, 1}) {
		t.Fatal(got)
	}
	// A vote cast before the author's removal stays, and a removed member cannot vote again.
	do(t, l, owner, Body{Type: Kicked, Subject: a.pub})
	denied(t, l, a, Body{Type: Voted, Target: poll.ID(), Choice: 0})
	c := clone(t, l)
	if got := c.Votes(poll.ID()); !slices.Equal(got, []int{1, 1, 1}) {
		t.Fatal(got)
	}
	// Polls are entries, votes are not.
	n := 0
	for _, e := range c.Entries() {
		if e.Type == Polled {
			n++
			if len(e.Options) != 3 {
				t.Fatal(e.Options)
			}
		}
		if e.Type == Voted {
			t.Fatal("vote shown as entry")
		}
	}
	if n != 1 {
		t.Fatal(n)
	}
}

func TestPins(t *testing.T) {
	owner, mod, member := newUser(t), newUser(t), newUser(t)
	l := group(t, owner, mod, member)
	do(t, l, owner, Body{Type: Ranked, Subject: mod.pub, Role: Moderator})
	m1 := do(t, l, member, Body{Type: Posted, Text: "one"})
	m2 := do(t, l, member, Body{Type: Posted, Text: "two"})
	denied(t, l, member, Body{Type: Pinned, Target: m1.ID()})
	denied(t, l, mod, Body{Type: Pinned, Target: "00"})
	do(t, l, mod, Body{Type: Pinned, Target: m1.ID()})
	do(t, l, owner, Body{Type: Pinned, Target: m2.ID()})
	if got := l.Pins(); len(got) != 2 {
		t.Fatal(got)
	}
	do(t, l, mod, Body{Type: Unpinned, Target: m1.ID()})
	if got := l.Pins(); len(got) != 1 || got[0] != m2.ID() {
		t.Fatal(got)
	}
	// A deleted message leaves the pins.
	do(t, l, owner, Body{Type: Deleted, Target: m2.ID()})
	if got := l.Pins(); len(got) != 0 {
		t.Fatal(got)
	}
	// Channels have no polls: a vote would show who subscribes.
	ch := channel(t, owner, member)
	denied(t, ch, member, Body{Type: Polled, Text: "q", Options: []string{"a", "b"}})
	denied(t, ch, owner, Body{Type: Polled, Text: "q", Options: []string{"a", "b"}})
}

func TestDecodeRejectsTrailingBytes(t *testing.T) {
	u := newUser(t)
	l := New()
	e := do(t, l, u, Body{Type: Created, Name: "x"})
	// Garbage after the JSON object is refused even when it is signed.
	body := append(append([]byte(nil), e.Body...), 'x')
	sig := ed25519.Sign(u.priv, append([]byte(domain), body...))
	if _, err := New().Add(Event{Body: body, Sig: sig}); err == nil {
		t.Fatal("trailing bytes accepted")
	}
}
