// Package grouplog is the replicated history of a group: an append-only DAG of signed events.
//
// Every replica that holds the same events computes the same members, roles and messages.
// An event is accepted only if its author was allowed to write it in its causal past.
// Rights that were revoked concurrently with an event void it, so a removed member cannot
// write "into the past" by choosing old parents.
package grouplog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	Created  = "GROUP_CREATED"
	Joined   = "MEMBER_JOINED"
	Left     = "MEMBER_LEFT"
	Kicked   = "MEMBER_KICKED"
	Posted   = "MESSAGE_CREATED"
	Edited   = "MESSAGE_EDITED"
	Deleted  = "MESSAGE_DELETED"
	Renamed  = "GROUP_UPDATED"
	Ranked   = "ROLE_CHANGED"
	Welcome  = "GROUP_WELCOME" // sets the welcome text shown to new members
	Pinned   = "MESSAGE_PINNED"
	Unpinned = "MESSAGE_UNPINNED"
	Polled   = "POLL_CREATED"
	Voted    = "POLL_VOTED"

	KindChannel = "channel" // value of Body.Kind in the first event of a channel
)

// Role orders what a member may do.
type Role int

const (
	None      Role = iota
	Member         // write
	Moderator      // and delete messages of others
	Admin          // and add or remove members and moderators, rename
	Owner          // and set roles; the creator, for good
)

var roleNames = []string{"none", "member", "moderator", "admin", "owner"}

func (r Role) String() string {
	if r < None || r > Owner {
		return "none"
	}
	return roleNames[r]
}

// ParseRole reads a role that can be assigned.
func ParseRole(s string) (Role, error) {
	for r := Member; r <= Admin; r++ {
		if roleNames[r] == s {
			return r, nil
		}
	}
	return None, errors.New("role must be member, moderator or admin")
}

const (
	version    = 1
	MaxBody    = 16 << 10
	MaxText    = 8192
	MaxName    = 64
	MaxMembers = 50
	// MaxSubscribers is the member limit of a channel.
	MaxSubscribers = 300
	MaxWelcome     = 1024
	MaxQuestion    = 500
	MaxOptionLen   = 100
	MinOptions     = 2
	MaxOptions     = 10
	maxParents     = 16
	maxControl     = 2000
	maxEvents      = 50000
	domain         = "gramium group event v1\x00"
)

// Body is the signed content of an event.
type Body struct {
	V       int      `json:"v"`
	Group   string   `json:"group,omitempty"` // ID of the first event; empty in that event
	Type    string   `json:"type"`
	Author  []byte   `json:"author"` // Ed25519 public key
	Time    int64    `json:"time"`   // claimed by the author
	Parents []string `json:"parents,omitempty"`
	Nonce   []byte   `json:"nonce,omitempty"`
	Subject []byte   `json:"subject,omitempty"` // member concerned
	Role    Role     `json:"role,omitempty"`
	Name    string   `json:"name,omitempty"`
	Text    string   `json:"text,omitempty"`
	Target  string   `json:"target,omitempty"`  // message concerned
	Kind    string   `json:"kind,omitempty"`    // "channel" in the first event of a channel
	Options []string `json:"options,omitempty"` // answers of a poll
	Choice  int      `json:"choice,omitempty"`  // index of the chosen answer in a vote
}

// Event is a signed body. Its ID is the hash of the body, so a group ID also
// fixes who created the group.
type Event struct {
	Body []byte `json:"body"`
	Sig  []byte `json:"sig"`
}

func (e Event) ID() string {
	sum := sha256.Sum256(e.Body)
	return hex.EncodeToString(sum[:])
}

type node struct {
	id      string
	event   Event
	body    Body
	parents []int
	past    bits // control events that happened before this one
	control int  // index among control events, or -1
}

type bits []uint64

func (b bits) has(i int) bool { return i/64 < len(b) && b[i/64]&(1<<(i%64)) != 0 }

func (b bits) set(i int) bits {
	for len(b) <= i/64 {
		b = append(b, 0)
	}
	b[i/64] |= 1 << (i % 64)
	return b
}

func (b bits) or(o bits) bits {
	for len(b) < len(o) {
		b = append(b, 0)
	}
	for i, w := range o {
		b[i] |= w
	}
	return b
}

// Log holds the events of one group. It is not safe for concurrent use.
type Log struct {
	nodes    []node // insertion order, so parents come first
	index    map[string]int
	controls []int // node index of each control event
	children []int // number of children of each node
	cache    *view
	buckets  [256]bucket
}

// bucket summarises the events whose ID starts with one byte: how many, and the XOR of
// their IDs. Two replicas with equal buckets hold the same events there.
type bucket struct {
	n   uint32
	xor [32]byte
}

func (l *Log) touch(id string, add bool) {
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 32 {
		return
	}
	b := &l.buckets[raw[0]]
	for i := range raw {
		b.xor[i] ^= raw[i]
	}
	if add {
		b.n++
	} else {
		b.n--
	}
}

func New() *Log { return &Log{index: make(map[string]int)} }

// ID is the group ID, empty for an empty log.
func (l *Log) ID() string {
	if len(l.nodes) == 0 {
		return ""
	}
	return l.nodes[0].id
}

func (l *Log) Len() int { return len(l.nodes) }

func (l *Log) Has(id string) bool { _, ok := l.index[id]; return ok }

func isControl(t string) bool {
	return t == Created || t == Joined || t == Left || t == Kicked || t == Ranked || t == Renamed || t == Welcome
}

// Channel reports whether the group is a channel: members below Moderator can only read.
func (l *Log) Channel() bool { return len(l.nodes) > 0 && l.nodes[0].body.Kind == KindChannel }

func validName(s string) bool {
	if s == "" || len(s) > MaxName || !utf8.ValidString(s) || strings.TrimSpace(s) != s || strings.HasPrefix(s, "#") {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func validText(s string) bool { return s != "" && len(s) <= MaxText && utf8.ValidString(s) }

func decode(e Event) (Body, error) {
	var b Body
	if len(e.Body) > MaxBody || len(e.Sig) != ed25519.SignatureSize {
		return b, errors.New("malformed event")
	}
	dec := json.NewDecoder(bytes.NewReader(e.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, fmt.Errorf("malformed event: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return b, errors.New("malformed event: trailing data")
	}
	if b.V != version {
		return b, errors.New("unsupported event version")
	}
	if len(b.Author) != ed25519.PublicKeySize || len(b.Parents) > maxParents ||
		len(b.Subject) != 0 && len(b.Subject) != ed25519.PublicKeySize {
		return b, errors.New("malformed event")
	}
	if !ed25519.Verify(b.Author, append([]byte(domain), e.Body...), e.Sig) {
		return b, errors.New("bad signature")
	}
	return b, nil
}

// Add checks an event and appends it. It reports false for an event already known.
func (l *Log) Add(e Event) (bool, error) { return l.add(e, false) }

// add appends an event. keep is for an event written on top of every head: it is
// concurrent with nothing, so the computed view stays valid and is only extended.
func (l *Log) add(e Event, keep bool) (bool, error) {
	id := e.ID()
	if l.Has(id) {
		return false, nil
	}
	b, err := decode(e)
	if err != nil {
		return false, err
	}
	n := node{id: id, event: e, body: b, control: -1}
	if len(l.nodes) == 0 {
		if b.Type != Created || b.Group != "" || len(b.Parents) != 0 || !validName(b.Name) || b.Kind != "" && b.Kind != KindChannel {
			return false, errors.New("the first event must create the group")
		}
	} else {
		if b.Group != l.ID() || b.Type == Created || len(b.Parents) == 0 {
			return false, errors.New("event does not belong to this group")
		}
		for _, p := range b.Parents {
			i, ok := l.index[p]
			if !ok {
				return false, errors.New("missing parent event")
			}
			n.parents = append(n.parents, i)
			n.past = n.past.or(l.nodes[i].past)
			if c := l.nodes[i].control; c >= 0 {
				n.past = n.past.set(c)
			}
		}
		if len(l.nodes) >= maxEvents || isControl(b.Type) && len(l.controls) >= maxControl {
			return false, errors.New("the group log is full")
		}
		if err := l.allowed(n); err != nil {
			return false, err
		}
	}
	at := len(l.nodes)
	if isControl(b.Type) {
		n.control = len(l.controls)
		l.controls = append(l.controls, at)
	}
	l.index[id] = at
	l.touch(id, true)
	l.nodes = append(l.nodes, n)
	l.children = append(l.children, 0)
	for _, p := range n.parents {
		l.children[p]++
	}
	if keep && n.control < 0 && l.cache != nil {
		l.cache.valid = append(l.cache.valid, true)
	} else {
		l.cache = nil
	}
	return true, nil
}

func (l *Log) owner() []byte { return l.nodes[0].body.Author }

// Owner is the key of the creator.
func (l *Log) Owner() []byte { return l.owner() }

// rights computes membership and rank of a key from the control events in set.
// ok, if not nil, leaves out void events. A removal beats every join it did not precede.
func (l *Log) rights(key []byte, set bits, ok []bool) Role {
	if bytes.Equal(key, l.owner()) {
		return Owner
	}
	var joins, removals, ranks []int
	for c, at := range l.controls {
		if !set.has(c) || ok != nil && !ok[at] {
			continue
		}
		b := &l.nodes[at].body
		switch {
		case b.Type == Joined && bytes.Equal(b.Subject, key):
			joins = append(joins, at)
		case b.Type == Kicked && bytes.Equal(b.Subject, key), b.Type == Left && bytes.Equal(b.Author, key):
			removals = append(removals, at)
		case b.Type == Ranked && bytes.Equal(b.Subject, key):
			ranks = append(ranks, at)
		}
	}
	before := func(a, b int) bool { return l.nodes[b].past.has(l.nodes[a].control) }
	member := slices.ContainsFunc(joins, func(j int) bool {
		return !slices.ContainsFunc(removals, func(r int) bool { return !before(r, j) })
	})
	if !member {
		return None
	}
	// Only the owner sets ranks. The latest one that no removal followed counts.
	role, latest := Member, -1
	for _, r := range ranks {
		if slices.ContainsFunc(removals, func(x int) bool { return before(r, x) }) {
			continue
		}
		if latest < 0 || before(latest, r) || !before(r, latest) && l.nodes[r].id > l.nodes[latest].id {
			role, latest = l.nodes[r].body.Role, r
		}
	}
	return role
}

// allowed reports whether the author could write the event in its causal past.
func (l *Log) allowed(n node) error {
	b := &n.body
	author := l.rights(b.Author, n.past, nil)
	deny := errors.New("not permitted: " + b.Type)
	if author == None {
		return deny
	}
	switch b.Type {
	case Joined:
		if author < Admin || len(b.Subject) == 0 || l.rights(b.Subject, n.past, nil) != None {
			return deny
		}
		limit := MaxMembers
		if l.Channel() {
			limit = MaxSubscribers
		}
		if len(l.members(n.past, nil)) >= limit {
			return errors.New("the group is full")
		}
	case Kicked:
		target := None
		if len(b.Subject) != 0 {
			target = l.rights(b.Subject, n.past, nil)
		}
		if author < Admin || target == None || target >= author {
			return deny
		}
	case Left:
		if author == Owner {
			return errors.New("the owner cannot leave")
		}
	case Ranked:
		if author != Owner || b.Role < Member || b.Role > Admin || len(b.Subject) == 0 {
			return deny
		}
		if r := l.rights(b.Subject, n.past, nil); r == None || r == Owner {
			return deny
		}
	case Renamed:
		if author < Admin || !validName(b.Name) {
			return deny
		}
	case Welcome:
		if author < Admin || len(b.Text) > MaxWelcome || !utf8.ValidString(b.Text) {
			return deny
		}
	case Polled:
		if !validPoll(b) {
			return errors.New("a poll needs a question and 2-10 answers")
		}
		if l.Channel() {
			// A vote would be signed by a subscriber and so expose who subscribes.
			return errors.New("channels have no polls: their subscribers stay hidden")
		}
	case Voted:
		if l.Channel() {
			return deny
		}
		i, ok := l.index[b.Target]
		if !ok || l.nodes[i].body.Type != Polled || !l.isBefore(i, n.parents) ||
			b.Choice < 0 || b.Choice >= len(l.nodes[i].body.Options) {
			return deny
		}
	case Pinned, Unpinned:
		i, ok := l.index[b.Target]
		if !ok || author < Moderator || !l.isBefore(i, n.parents) ||
			l.nodes[i].body.Type != Posted && l.nodes[i].body.Type != Polled {
			return deny
		}
	case Posted:
		if !validText(b.Text) {
			return errors.New("message must be 1-8192 bytes of UTF-8")
		}
		if l.Channel() && author < Moderator {
			return errors.New("only editors and admins can post in a channel")
		}
	case Edited, Deleted:
		i, ok := l.index[b.Target]
		kind := l.nodes[i].body.Type
		if !ok || kind != Posted && !(b.Type == Deleted && kind == Polled) || !l.isBefore(i, n.parents) {
			return deny
		}
		own := bytes.Equal(l.nodes[i].body.Author, b.Author)
		if b.Type == Edited && l.Channel() && author < Moderator {
			return deny
		}
		if b.Type == Edited && (!own || !validText(b.Text)) || b.Type == Deleted && !own && author < Moderator {
			return deny
		}
	default:
		return errors.New("unknown event type")
	}
	return nil
}

// ancestors marks the given nodes and everything before them.
func (l *Log) ancestors(from []int) []bool {
	seen := make([]bool, len(l.nodes))
	top := -1
	for _, i := range from {
		seen[i] = true
		top = max(top, i)
	}
	for i := top; i >= 0; i-- {
		if seen[i] {
			for _, p := range l.nodes[i].parents {
				seen[p] = true
			}
		}
	}
	return seen
}

func (l *Log) isBefore(target int, parents []int) bool { return l.ancestors(parents)[target] }

// Info describes a member.
type Info struct {
	Key  []byte
	Role Role
}

func (l *Log) members(set bits, ok []bool) []Info {
	keys := [][]byte{l.owner()}
	seen := map[string]bool{string(l.owner()): true}
	for c, at := range l.controls {
		b := &l.nodes[at].body
		if set.has(c) && b.Type == Joined && !seen[string(b.Subject)] {
			seen[string(b.Subject)] = true
			keys = append(keys, b.Subject)
		}
	}
	var out []Info
	for _, k := range keys {
		if r := l.rights(k, set, ok); r != None {
			out = append(out, Info{Key: k, Role: r})
		}
	}
	return out
}

// view is what follows from all events: which are void, and the group as it is now.
type view struct {
	valid []bool
	state State
}

// State is the group as it is now.
type State struct {
	Name    string
	Welcome string // welcome text; empty if none
	Channel bool
	Members []Info
}

// Role of a key, None if it is not a member.
func (s State) Role(key []byte) Role {
	for _, m := range s.Members {
		if bytes.Equal(m.Key, key) {
			return m.Role
		}
	}
	return None
}

// revokes reports whether event r takes from key a right of the given rank.
func (l *Log) revokes(r int, key []byte, need Role) bool {
	b := &l.nodes[r].body
	switch b.Type {
	case Kicked:
		return bytes.Equal(b.Subject, key)
	case Left:
		return bytes.Equal(b.Author, key)
	case Ranked:
		return bytes.Equal(b.Subject, key) && b.Role < need
	}
	return false
}

func (l *Log) need(n *node) Role {
	switch n.body.Type {
	case Joined, Kicked, Renamed, Welcome:
		return Admin
	case Pinned, Unpinned:
		return Moderator
	case Posted, Edited, Polled:
		if l.Channel() {
			return Moderator
		}
	case Deleted:
		if t := l.index[n.body.Target]; !bytes.Equal(l.nodes[t].body.Author, n.body.Author) {
			return Moderator
		}
	}
	return Member
}

func (l *Log) compute() *view {
	if l.cache != nil {
		return l.cache
	}
	valid := make([]bool, len(l.nodes))
	// What each revoking event had seen: those events are not concurrent with it.
	seen := make(map[int][]bool)
	var revoking []int
	for _, at := range l.controls {
		switch l.nodes[at].body.Type {
		case Kicked, Left, Ranked:
			revoking = append(revoking, at)
			seen[at] = l.ancestors([]int{at})
		}
	}
	concurrent := func(e, r int) bool {
		n := &l.nodes[e]
		return e != r && !seen[r][e] && !n.past.has(l.nodes[r].control)
	}
	// Control events of others are voided only by the owner or by their own leaving,
	// which keeps the rules free of cycles. Then everything else is checked.
	check := func(at int, by func(r int) bool) bool {
		n := &l.nodes[at]
		if at == 0 || bytes.Equal(n.body.Author, l.owner()) {
			return true
		}
		need := l.need(n)
		if l.rights(n.body.Author, n.past, valid) < need {
			return false
		}
		return !slices.ContainsFunc(revoking, func(r int) bool {
			return by(r) && l.revokes(r, n.body.Author, need) && concurrent(at, r)
		})
	}
	for _, at := range l.controls {
		valid[at] = check(at, func(r int) bool {
			author := l.nodes[r].body.Author
			return bytes.Equal(author, l.owner()) || bytes.Equal(author, l.nodes[at].body.Author)
		})
	}
	for at := range l.nodes {
		if l.nodes[at].control < 0 {
			valid[at] = check(at, func(r int) bool { return valid[r] })
		}
	}
	var all bits
	for c := range l.controls {
		all = all.set(c)
	}
	v := &view{valid: valid}
	if len(l.nodes) > 0 {
		v.state.Members = l.members(all, valid)
		// The latest name in causal order wins; concurrent ones are settled by ID.
		latest := 0
		for _, at := range l.controls {
			b := &l.nodes[at].body
			if valid[at] && b.Type == Renamed && (latest == 0 || l.nodes[at].past.has(l.nodes[latest].control) ||
				!l.nodes[latest].past.has(l.nodes[at].control) && l.nodes[at].id > l.nodes[latest].id) {
				latest = at
			}
		}
		v.state.Name = l.nodes[latest].body.Name
		v.state.Channel = l.Channel()
		// The latest welcome text wins in the same way.
		welcome := -1
		for _, at := range l.controls {
			if valid[at] && l.nodes[at].body.Type == Welcome && (welcome < 0 || l.nodes[at].past.has(l.nodes[welcome].control) ||
				!l.nodes[welcome].past.has(l.nodes[at].control) && l.nodes[at].id > l.nodes[welcome].id) {
				welcome = at
			}
		}
		if welcome >= 0 {
			v.state.Welcome = l.nodes[welcome].body.Text
		}
	}
	l.cache = v
	return v
}

// State returns the current name and members.
func (l *Log) State() State { return l.compute().state }

// Entry is one line of the group's history.
type Entry struct {
	ID      string
	Type    string
	Author  []byte
	Subject []byte
	Role    Role
	Time    time.Time
	Text    string   // message text, or the new name
	Options []string // answers, for a poll
	Edited  bool
}

// Entries lists the valid history in causal order, with edits and deletions applied.
func (l *Log) Entries() []Entry {
	v := l.compute()
	var out []Entry
	at := make(map[string]int)
	gone := make(map[string]bool)
	for i := range l.nodes {
		if !v.valid[i] {
			continue
		}
		n := &l.nodes[i]
		b := &n.body
		switch b.Type {
		case Edited:
			if j, ok := at[b.Target]; ok {
				out[j].Text, out[j].Edited = b.Text, true
			}
		case Deleted:
			gone[b.Target] = true
		case Pinned, Unpinned, Voted:
			// shown through Pins and Votes
		default:
			text := b.Text
			if b.Type == Created || b.Type == Renamed {
				text = b.Name
			}
			at[n.id] = len(out)
			out = append(out, Entry{ID: n.id, Type: b.Type, Author: b.Author, Subject: b.Subject,
				Role: b.Role, Time: time.Unix(b.Time, 0), Text: text, Options: b.Options})
		}
	}
	return slices.DeleteFunc(out, func(e Entry) bool { return gone[e.ID] })
}

// heads are the events nothing follows yet.
func (l *Log) heads() []string {
	var out []string
	for i := len(l.nodes) - 1; i >= 0 && len(out) < maxParents; i-- {
		if l.children[i] == 0 {
			out = append(out, l.nodes[i].id)
		}
	}
	return out
}

// Append signs a new event on top of the log and adds it. public is the signer's key.
func (l *Log) Append(b Body, public []byte, sign func([]byte) ([]byte, error)) (Event, error) {
	b.V, b.Author, b.Time = version, public, time.Now().Unix()
	if len(l.nodes) == 0 {
		b.Nonce = make([]byte, 16)
		if _, err := rand.Read(b.Nonce); err != nil {
			return Event{}, err
		}
	} else {
		b.Group, b.Parents = l.ID(), l.heads()
	}
	data, err := json.Marshal(b)
	if err != nil {
		return Event{}, err
	}
	if len(data) > MaxBody {
		return Event{}, errors.New("message too large")
	}
	e := Event{Body: data}
	if e.Sig, err = sign(append([]byte(domain), data...)); err != nil {
		return Event{}, err
	}
	if !isControl(b.Type) && len(l.nodes) > 0 {
		// Cheap path, for the common case of a message.
		if l.State().Role(public) == None {
			return Event{}, errors.New("not permitted: your rights were revoked")
		}
		if _, err := l.add(e, true); err != nil {
			return Event{}, err
		}
		return e, nil
	}
	// Refuse to write what would be void at once.
	if _, err := l.Add(e); err != nil {
		return Event{}, err
	}
	if !l.compute().valid[len(l.nodes)-1] {
		l.dropLast()
		return Event{}, errors.New("not permitted: your rights were revoked")
	}
	return e, nil
}

func (l *Log) dropLast() {
	last := len(l.nodes) - 1
	n := l.nodes[last]
	for _, p := range n.parents {
		l.children[p]--
	}
	if n.control >= 0 {
		l.controls = l.controls[:n.control]
	}
	delete(l.index, n.id)
	l.touch(n.id, false)
	l.nodes, l.children, l.cache = l.nodes[:last], l.children[:last], nil
}

// Recent returns the IDs of the newest events, which a peer uses to tell what we have.
func (l *Log) Recent(n int) []string {
	var out []string
	for _, x := range l.nodes[max(len(l.nodes)-n, 0):] {
		out = append(out, x.id)
	}
	return out
}

// Missing returns, parents first, the events a peer with the events in have may lack.
func (l *Log) Missing(have []string) []Event {
	var known []int
	for _, id := range have {
		if i, ok := l.index[id]; ok {
			known = append(known, i)
		}
	}
	has := l.ancestors(known)
	var out []Event
	for i, n := range l.nodes {
		if !has[i] {
			out = append(out, n.event)
		}
	}
	return out
}

// Buckets summarises all events in 256 buckets, for finding what differs.
func (l *Log) Buckets() []byte {
	out := make([]byte, 0, 256*36)
	for _, b := range l.buckets {
		out = binary.BigEndian.AppendUint32(out, b.n)
		out = append(out, b.xor[:]...)
	}
	return out
}

// MissingFor returns, parents first, what a peer may lack. If it named events we
// know, that is everything outside their history. Otherwise (the replicas have drifted
// further apart than the recent events reach) the buckets narrow it down to the
// events in buckets that differ. Over-sending is harmless; the receiver drops duplicates.
func (l *Log) MissingFor(have []string, buckets []byte) []Event {
	var known []int
	for _, id := range have {
		if i, ok := l.index[id]; ok {
			known = append(known, i)
		}
	}
	if len(known) > 0 || len(buckets) != 256*36 {
		return l.Missing(have)
	}
	mine := l.Buckets()
	var out []Event
	for _, n := range l.nodes {
		raw, _ := hex.DecodeString(n.id)
		at := int(raw[0]) * 36
		if !bytes.Equal(buckets[at:at+36], mine[at:at+36]) {
			out = append(out, n.event)
		}
	}
	return out
}

// Removal returns what a removed member needs to learn that it is out: the events
// up to its removal, and nothing later.
func (l *Log) Removal(key []byte) []Event {
	v := l.compute()
	var at []int
	for _, i := range l.controls {
		if v.valid[i] && (l.nodes[i].body.Type == Kicked || l.nodes[i].body.Type == Left) && l.revokes(i, key, Member) {
			at = append(at, i)
		}
	}
	has := l.ancestors(at)
	var out []Event
	for i, n := range l.nodes {
		if has[i] {
			out = append(out, n.event)
		}
	}
	return out
}

func validPoll(b *Body) bool {
	if !validText(b.Text) || len(b.Text) > MaxQuestion || len(b.Options) < MinOptions || len(b.Options) > MaxOptions {
		return false
	}
	seen := map[string]bool{}
	for _, o := range b.Options {
		if o == "" || len(o) > MaxOptionLen || !utf8.ValidString(o) || seen[o] || strings.ContainsFunc(o, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return false
		}
		seen[o] = true
	}
	return true
}

// later orders two events: one that follows the other in the log wins; concurrent ones
// are ordered by claimed time, then by ID, the same on every replica.
func (l *Log) later(a, b int) bool {
	if l.isBefore(b, l.nodes[a].parents) {
		return true
	}
	if l.isBefore(a, l.nodes[b].parents) {
		return false
	}
	if ta, tb := l.nodes[a].body.Time, l.nodes[b].body.Time; ta != tb {
		return ta > tb
	}
	return l.nodes[a].id > l.nodes[b].id
}

// Votes counts the answers of a poll. Each member counts once, with the latest vote;
// a vote written concurrently with its author's removal is void, one written before it stays.
func (l *Log) Votes(poll string) []int {
	at, ok := l.index[poll]
	if !ok || l.nodes[at].body.Type != Polled {
		return nil
	}
	v := l.compute()
	counts := make([]int, len(l.nodes[at].body.Options))
	latest := map[string]int{}
	for i := range l.nodes {
		b := &l.nodes[i].body
		if !v.valid[i] || b.Type != Voted || b.Target != poll {
			continue
		}
		if j, seen := latest[string(b.Author)]; !seen || l.later(i, j) {
			latest[string(b.Author)] = i
		}
	}
	for _, i := range latest {
		counts[l.nodes[i].body.Choice]++
	}
	return counts
}

// Pins lists the pinned messages that still exist, the most recently pinned last.
func (l *Log) Pins() []string {
	v := l.compute()
	last := map[string]int{}
	gone := map[string]bool{}
	for i := range l.nodes {
		b := &l.nodes[i].body
		if !v.valid[i] {
			continue
		}
		switch b.Type {
		case Deleted:
			gone[b.Target] = true
		case Pinned, Unpinned:
			if j, seen := last[b.Target]; !seen || l.later(i, j) {
				last[b.Target] = i
			}
		}
	}
	var at []int
	for target, i := range last {
		if l.nodes[i].body.Type == Pinned && !gone[target] {
			at = append(at, i)
		}
	}
	slices.SortFunc(at, func(a, b int) int {
		if l.later(a, b) {
			return 1
		}
		return -1
	})
	var out []string
	for _, i := range at {
		out = append(out, l.nodes[i].body.Target)
	}
	return out
}
