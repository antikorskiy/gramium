package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"

	"gramium/internal/grouplog"
	"gramium/internal/link"
	"gramium/internal/pq"
	"gramium/internal/safe"
)

// A group is a signed event log (internal/grouplog) that every member replicates.
// Events travel over the pairwise encrypted channel to current members only.
// There is no group key and no server.
const (
	groupProtocol = protocol.ID("/gramium/group/1.0.0")
	groupInterval = time.Minute
	groupParallel = 4
	inviteTTL     = 7 * 24 * time.Hour
)

// GroupMember is one participant.
type GroupMember struct {
	PeerID string
	Name   string // contact name, "you", or empty
	Role   grouplog.Role
}

// Group is a group this node belongs to.
type Group struct {
	ID      string
	Name    string
	Role    grouplog.Role // ours
	Members []GroupMember
	Channel bool // only moderators and above post; the others read
	// Subscribers counts the readers of a channel. Their keys are hidden: the log holds
	// only a per-channel pseudonym for each, so nobody but the staff node that took the
	// subscription can tell who they are, and it keeps that list private.
	Subscribers int
	Welcome     string // shown to new members
}

// ---- keys ----

func (n *Node) groupKey() ([]byte, error) { return n.PrivKey.GetPublic().Raw() }

// ---- hidden subscribers ----

// chanKey is the pseudonym this node uses as a subscriber of a channel, or nil.
func (n *Node) chanKey(gid string) crypto.PrivKey {
	var blob []byte
	if n.DB.QueryRow("SELECT key FROM chan_keys WHERE gid = ?", gid).Scan(&blob) != nil {
		return nil
	}
	k, err := crypto.UnmarshalPrivateKey(blob)
	if err != nil {
		return nil
	}
	return k
}

// signer returns the key this node acts with inside l, and its public half. In a
// channel a subscriber acts under its pseudonym; staff act under their identity.
func (n *Node) signer(l *grouplog.Log) (crypto.PrivKey, []byte, error) {
	own, err := n.groupKey()
	if err != nil {
		return nil, nil, err
	}
	if l != nil && l.Channel() && l.State().Role(own) == grouplog.None {
		if k := n.chanKey(l.ID()); k != nil {
			raw, err := k.GetPublic().Raw()
			return k, raw, err
		}
	}
	return n.PrivKey, own, nil
}

// logKey maps a calling peer to its key in the log: the pseudonym it subscribed with,
// unless the peer is itself in the log (staff).
func (n *Node) logKey(l *grouplog.Log, peer []byte) []byte {
	if !l.Channel() || l.State().Role(peer) != grouplog.None {
		return peer
	}
	var pseudo []byte
	if n.DB.QueryRow("SELECT pseudo FROM channel_subs WHERE gid = ? AND peer = ?", l.ID(), peer).Scan(&pseudo) == nil {
		return pseudo
	}
	return peer
}

func peerKey(pid peer.ID) ([]byte, error) {
	public, err := pid.ExtractPublicKey()
	if err != nil {
		return nil, err
	}
	return public.Raw()
}

func keyPeer(key []byte) (peer.ID, error) {
	public, err := crypto.UnmarshalEd25519PublicKey(key)
	if err != nil {
		return "", err
	}
	return peer.IDFromPublicKey(public)
}

// keyLabel names the owner of a key for display.
func (n *Node) keyLabel(key []byte) (id, label string) {
	pid, err := keyPeer(key)
	if err != nil {
		return "", "?"
	}
	id = pid.String()
	if pid == n.PeerID {
		return id, "you"
	}
	if c, err := n.contactWhere("peer_id = ?", id); err == nil && c.Name != "" {
		return id, c.Name
	}
	return id, id[max(len(id)-8, 0):]
}

// ---- storage. Callers hold groupMu. ----

func (n *Node) loadGroups() error {
	if n.groups != nil {
		return nil
	}
	rows, err := n.DB.Query("SELECT gid, body, sig FROM group_events ORDER BY seq")
	if err != nil {
		return err
	}
	defer rows.Close()
	groups := make(map[string]*grouplog.Log)
	for rows.Next() {
		var gid string
		var e grouplog.Event
		if err := rows.Scan(&gid, &e.Body, &e.Sig); err != nil {
			return err
		}
		l := groups[gid]
		if l == nil {
			l = grouplog.New()
		}
		// Loading checks every signature and permission again.
		if _, err := l.Add(e); err == nil && l.ID() == gid {
			groups[gid] = l
		}
	}
	n.groups = groups
	return rows.Err()
}

func (n *Node) storeEvent(gid string, e grouplog.Event) error {
	_, err := n.DB.Exec("INSERT OR IGNORE INTO group_events (gid, id, body, sig) VALUES (?, ?, ?, ?)", gid, e.ID(), e.Body, e.Sig)
	return err
}

func (n *Node) groupFlag(gid, flag string) bool {
	var v int
	n.DB.QueryRow("SELECT "+flag+" FROM group_local WHERE gid = ?", gid).Scan(&v)
	return v != 0
}

func (n *Node) setGroupFlags(gid string, hidden, leaving bool) error {
	_, err := n.DB.Exec("INSERT OR REPLACE INTO group_local (gid, hidden, leaving) VALUES (?, ?, ?)", gid, hidden, leaving)
	return err
}

// visible returns the groups this node is a member of.
func (n *Node) visible() ([]*grouplog.Log, error) {
	if err := n.loadGroups(); err != nil {
		return nil, err
	}
	var out []*grouplog.Log
	for gid, l := range n.groups {
		_, key, err := n.signer(l)
		if err != nil {
			return nil, err
		}
		if l.State().Role(key) != grouplog.None && !n.groupFlag(gid, "hidden") {
			out = append(out, l)
		}
	}
	slices.SortFunc(out, func(a, b *grouplog.Log) int {
		return strings.Compare(a.State().Name+a.ID(), b.State().Name+b.ID())
	})
	return out, nil
}

// find matches "#name", a name, or the start of a group ID.
func (n *Node) find(ref string) (*grouplog.Log, error) {
	ref = strings.TrimPrefix(ref, "#")
	logs, err := n.visible()
	if err != nil {
		return nil, err
	}
	var found []*grouplog.Log
	for _, l := range logs {
		if strings.EqualFold(l.State().Name, ref) || len(ref) >= 6 && strings.HasPrefix(l.ID(), strings.ToLower(ref)) {
			found = append(found, l)
		}
	}
	switch len(found) {
	case 0:
		return nil, errors.New("no such group")
	case 1:
		return found[0], nil
	}
	return nil, errors.New("several groups have this name; use #<id> from /group list")
}

func (n *Node) describe(l *grouplog.Log) Group {
	state := l.State()
	g := Group{ID: l.ID(), Name: state.Name, Channel: state.Channel, Welcome: state.Welcome}
	_, mine, _ := n.signer(l)
	for _, m := range state.Members {
		if state.Channel && m.Role < grouplog.Moderator {
			g.Subscribers++
			if bytes.Equal(m.Key, mine) {
				g.Role = m.Role
			}
			continue
		}
		id, name := n.keyLabel(m.Key)
		if id == n.PeerID.String() {
			g.Role = m.Role
		}
		g.Members = append(g.Members, GroupMember{PeerID: id, Name: name, Role: m.Role})
	}
	return g
}

// Groups lists the groups this node is in.
func (n *Node) Groups() ([]Group, error) {
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	logs, err := n.visible()
	if err != nil {
		return nil, err
	}
	var out []Group
	for _, l := range logs {
		out = append(out, n.describe(l))
	}
	return out, nil
}

// FindGroup matches "#name" or "#id".
func (n *Node) FindGroup(ref string) (Group, error) {
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return Group{}, err
	}
	return n.describe(l), nil
}

// ---- local changes ----

func (n *Node) memberKey(identifier string) ([]byte, error) {
	var pid peer.ID
	c, err := n.FindContact(identifier)
	switch {
	case err == nil && c.PeerID != "" && !c.Blocked:
		pid, err = peer.Decode(c.PeerID)
	case errors.Is(err, ErrContactNotFound):
		pid, err = peer.Decode(trimGramiumPrefix(identifier))
	case err == nil:
		err = errors.New("this contact cannot be added")
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", identifier, err)
	}
	if pid == n.PeerID {
		return nil, errors.New("that is you")
	}
	return peerKey(pid)
}

// write signs events on top of a group, stores them and starts replication.
// Callers hold groupMu.
func (n *Node) write(l *grouplog.Log, bodies ...grouplog.Body) error {
	priv, key, err := n.signer(l)
	if err != nil {
		return err
	}
	for _, b := range bodies {
		e, err := l.Append(b, key, priv.Sign)
		if err != nil {
			return err
		}
		if err := n.storeEvent(l.ID(), e); err != nil {
			return err
		}
	}
	if err := n.save(); err != nil {
		return err
	}
	select {
	case n.groupWake <- struct{}{}:
	default:
	}
	return nil
}

func (n *Node) change(ref string, bodies ...grouplog.Body) error {
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return err
	}
	return n.write(l, bodies...)
}

// CreateGroup starts a group owned by this node and adds the contacts.
func (n *Node) CreateGroup(name string, contacts []string) (Group, error) {
	if n.readOnly() {
		return Group{}, ErrReadOnly
	}
	return n.createGroup(name, "", contacts)
}

// CreateChannel starts a channel: only moderators and above post, subscribers read.
func (n *Node) CreateChannel(name string, contacts []string) (Group, error) {
	if n.readOnly() {
		return Group{}, ErrReadOnly
	}
	return n.createGroup(name, grouplog.KindChannel, contacts)
}

// SetWelcome sets the text new members see; empty removes it. Admins and the creator can.
func (n *Node) SetWelcome(ref, text string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	if len(text) > grouplog.MaxWelcome || safe.Text(text, grouplog.MaxWelcome) != text {
		return fmt.Errorf("the welcome text must be printable text of at most %d bytes", grouplog.MaxWelcome)
	}
	return n.change(ref, grouplog.Body{Type: grouplog.Welcome, Text: text})
}

func (n *Node) createGroup(name, kind string, contacts []string) (Group, error) {
	limit := grouplog.MaxMembers
	if kind == grouplog.KindChannel {
		if len(contacts) > 0 {
			return Group{}, errors.New("subscribers join a channel by invitation, so that nobody learns who they are")
		}
		limit = grouplog.MaxSubscribers
	}
	var keys [][]byte
	for _, identifier := range contacts {
		key, err := n.memberKey(identifier)
		if err != nil {
			return Group{}, err
		}
		keys = append(keys, key)
	}
	if len(keys) >= limit {
		return Group{}, fmt.Errorf("at most %d members", limit)
	}

	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	if err := n.loadGroups(); err != nil {
		return Group{}, err
	}
	public, err := n.groupKey()
	if err != nil {
		return Group{}, err
	}
	l := grouplog.New()
	first, err := l.Append(grouplog.Body{Type: grouplog.Created, Name: name, Kind: kind}, public, n.PrivKey.Sign)
	if err != nil {
		return Group{}, errors.New("the name must be 1-64 printable characters and not start with #")
	}
	if err := n.storeEvent(l.ID(), first); err != nil {
		return Group{}, err
	}
	n.groups[l.ID()] = l
	var bodies []grouplog.Body
	for i, key := range keys {
		if !slices.ContainsFunc(keys[:i], func(k []byte) bool { return string(k) == string(key) }) {
			bodies = append(bodies, grouplog.Body{Type: grouplog.Joined, Subject: key})
		}
	}
	if err := n.write(l, bodies...); err != nil {
		return Group{}, err
	}
	return n.describe(l), nil
}

// SetMember adds or removes a member.
func (n *Node) SetMember(ref, identifier string, add bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	key, err := n.memberKey(identifier)
	if err != nil {
		return err
	}
	kind := grouplog.Kicked
	if add {
		kind = grouplog.Joined
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return err
	}
	if l.Channel() {
		if add {
			return errors.New("subscribers join a channel by invitation; editors are added with /group role")
		}
		key = n.logKey(l, key) // a subscriber is known by its pseudonym
	}
	return n.write(l, grouplog.Body{Type: kind, Subject: key})
}

// SetRole changes a member's role; only the creator can.
func (n *Node) SetRole(ref, identifier, role string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	r, err := grouplog.ParseRole(role)
	if err != nil {
		return err
	}
	key, err := n.memberKey(identifier)
	if err != nil {
		return err
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return err
	}
	if l.Channel() {
		// Staff appear in the log under their identity; subscribers never do.
		_, mine, err := n.signer(l)
		if err != nil {
			return err
		}
		if l.State().Role(mine) != grouplog.Owner {
			return errors.New("only the creator can change roles")
		}
		in := l.State().Role(key) != grouplog.None
		switch {
		case r >= grouplog.Moderator && !in:
			return n.write(l, grouplog.Body{Type: grouplog.Joined, Subject: key},
				grouplog.Body{Type: grouplog.Ranked, Subject: key, Role: r})
		case r < grouplog.Moderator:
			if !in {
				return nil
			}
			// A plain member with a real key would show who reads: staff are removed instead.
			return n.write(l, grouplog.Body{Type: grouplog.Kicked, Subject: key})
		}
	}
	return n.write(l, grouplog.Body{Type: grouplog.Ranked, Subject: key, Role: r})
}

func (n *Node) RenameGroup(ref, name string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	return n.change(ref, grouplog.Body{Type: grouplog.Renamed, Name: name})
}

func (n *Node) SendGroup(ref, text string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	return n.change(ref, grouplog.Body{Type: grouplog.Posted, Text: text})
}

// target finds a message by the start of its event ID.
func target(l *grouplog.Log, prefix string) (string, error) {
	prefix = strings.ToLower(strings.TrimPrefix(prefix, "#"))
	var found []string
	for _, e := range l.Entries() {
		if (e.Type == grouplog.Posted || e.Type == grouplog.Polled) && len(prefix) >= 4 && strings.HasPrefix(e.ID, prefix) {
			found = append(found, e.ID)
		}
	}
	if len(found) != 1 {
		return "", errors.New("no single message with this id; see /history")
	}
	return found[0], nil
}

// ChangeGroupMessage edits a message, or deletes it when text is empty.
// Deleting hides it; replicas keep the signed event.
func (n *Node) ChangeGroupMessage(ref, id, text string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return err
	}
	full, err := target(l, id)
	if err != nil {
		return err
	}
	b := grouplog.Body{Type: grouplog.Deleted, Target: full}
	if text != "" {
		b.Type, b.Text = grouplog.Edited, text
	}
	return n.write(l, b)
}

// CreatePoll posts a poll with 2-10 answers. In a channel only editors and admins can.
func (n *Node) CreatePoll(ref, question string, options []string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	return n.change(ref, grouplog.Body{Type: grouplog.Polled, Text: question, Options: options})
}

// VotePoll votes for answer number choice (1-based) of a poll; voting again changes the vote.
// Votes are signed events that every member can read: a poll is not secret.
func (n *Node) VotePoll(ref, id string, choice int) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return err
	}
	full, err := target(l, id)
	if err != nil {
		return err
	}
	return n.write(l, grouplog.Body{Type: grouplog.Voted, Target: full, Choice: choice - 1})
}

// PinMessage pins or unpins a message or poll. Moderators and above can.
func (n *Node) PinMessage(ref, id string, pin bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return err
	}
	full, err := target(l, id)
	if err != nil {
		return err
	}
	kind := grouplog.Unpinned
	if pin {
		kind = grouplog.Pinned
	}
	return n.write(l, grouplog.Body{Type: kind, Target: full})
}

// pollText renders a poll with its answers and, when votes is not nil, the counts.
func pollText(e grouplog.Entry, votes []int) string {
	var b strings.Builder
	b.WriteString("[poll] " + e.Text)
	for i, o := range e.Options {
		fmt.Fprintf(&b, "\n  %d) %s", i+1, o)
		if votes != nil && i < len(votes) {
			fmt.Fprintf(&b, "  (%d)", votes[i])
		}
	}
	return b.String()
}

// LeaveGroup leaves a group. The creator instead removes everybody.
func (n *Node) LeaveGroup(ref string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return err
	}
	_, key, err := n.signer(l)
	if err != nil {
		return err
	}
	state := l.State()
	var bodies []grouplog.Body
	owner := state.Role(key) == grouplog.Owner
	if owner {
		for _, m := range state.Members {
			if m.Role != grouplog.Owner {
				bodies = append(bodies, grouplog.Body{Type: grouplog.Kicked, Subject: m.Key})
			}
		}
	} else {
		bodies = []grouplog.Body{{Type: grouplog.Left}}
	}
	// "leaving" keeps replicating until another member has the Left event.
	if err := n.setGroupFlags(l.ID(), true, !owner); err != nil {
		return err
	}
	return n.write(l, bodies...)
}

// ---- reading ----

var groupNotes = map[string]string{
	grouplog.Created: "created the group", grouplog.Joined: "added", grouplog.Left: "left the group",
	grouplog.Kicked: "removed", grouplog.Renamed: "renamed the group to", grouplog.Ranked: "set the role of",
	grouplog.Welcome: "changed the welcome text",
}

func (n *Node) message(gid string, e grouplog.Entry) Message {
	id, label := n.keyLabel(e.Author)
	m := Message{Group: gid, Ref: e.ID[:8], Sender: label, Outgoing: id == n.PeerID.String(),
		Text: e.Text, Time: e.Time, State: StateDelivered}
	if e.Edited {
		m.Text += " (edited)"
	}
	if note := groupNotes[e.Type]; note != "" {
		if len(e.Subject) > 0 {
			_, subject := n.keyLabel(e.Subject)
			note += " " + subject
		}
		switch e.Type {
		case grouplog.Renamed:
			note += " " + e.Text
		case grouplog.Ranked:
			note += ": " + e.Role.String()
		}
		m.Text = "[" + note + "]"
	}
	return m
}

// GroupHistory returns the last limit entries of a group in causal order.
func (n *Node) GroupHistory(ref string, limit int) ([]Message, error) {
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return nil, err
	}
	entries := l.Entries()
	var out []Message
	if w := l.State().Welcome; w != "" {
		// Shown first, as the pinned welcome of the group.
		first := time.Time{}
		if len(entries) > 0 {
			first = entries[0].Time
		}
		out = append(out, Message{Group: l.ID(), Ref: "welcome", Sender: "welcome", Text: w, Time: first, State: StateDelivered})
	}
	// Pinned messages come first, as the pinned block of the group.
	for _, id := range l.Pins() {
		for _, e := range entries {
			if e.ID == id {
				m := n.message(l.ID(), e)
				if e.Type == grouplog.Polled {
					m.Text = pollText(e, l.Votes(e.ID))
				}
				m.Ref, m.Text = "pinned", "[pinned "+e.ID[:8]+"] "+m.Text
				out = append(out, m)
			}
		}
	}
	for _, e := range entries[max(len(entries)-limit, 0):] {
		if l.Channel() && (e.Type == grouplog.Joined || e.Type == grouplog.Left || e.Type == grouplog.Kicked) {
			continue // subscribers are not shown, not even as pseudonyms
		}
		m := n.message(l.ID(), e)
		if e.Type == grouplog.Polled {
			m.Text = pollText(e, l.Votes(e.ID))
		}
		out = append(out, m)
	}
	return out, nil
}

// searchGroups returns matching group messages, newest first.
func (n *Node) searchGroups(query, ref string, limit int) ([]Found, error) {
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	logs, err := n.visible()
	if ref != "" {
		var l *grouplog.Log
		l, err = n.find(ref)
		logs = []*grouplog.Log{l}
	}
	if err != nil {
		return nil, err
	}
	var out []Found
	for _, l := range logs {
		entries := l.Entries()
		for i := len(entries) - 1; i >= 0 && len(out) < limit; i-- {
			if e := entries[i]; e.Type == grouplog.Posted && strings.Contains(strings.ToLower(e.Text), query) {
				out = append(out, Found{Message: n.message(l.ID(), e), Group: l.State().Name})
			}
		}
	}
	return out, nil
}

// ---- invitations ----

// GroupInvite returns a single-use link that lets its holder join through this node.
// If forWhom names a contact or peer ID, only that peer can use it.
func (n *Node) GroupInvite(ref, forWhom string) (string, error) {
	var bound []byte
	if forWhom != "" {
		var err error
		if bound, err = n.memberKey(forWhom); err != nil {
			return "", err
		}
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	l, err := n.find(ref)
	if err != nil {
		return "", err
	}
	key, err := n.groupKey()
	if err != nil {
		return "", err
	}
	if l.State().Role(key) < grouplog.Admin {
		return "", errors.New("only the creator and admins invite")
	}
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return "", err
	}
	hash := sha256.Sum256(token)
	if _, err := n.DB.Exec("INSERT INTO group_invites (hash, gid, expires) VALUES (?, ?, ?)",
		hash[:], l.ID(), time.Now().Add(inviteTTL).Unix()); err != nil {
		return "", err
	}
	if bound != nil {
		if _, err := n.DB.Exec("INSERT INTO group_invite_keys (hash, key) VALUES (?, ?)", hash[:], bound); err != nil {
			return "", err
		}
	}
	inv := link.Invite{Peer: []byte(n.PeerID)}
	gid, err := hex.DecodeString(l.ID())
	if err != nil {
		return "", err
	}
	copy(inv.Group[:], gid)
	copy(inv.Token[:], token)
	addrs := n.Addrs()
	// Direct addresses first, then relayed ones; loopback helps only on this computer.
	rank := func(s string) int {
		switch {
		case strings.HasPrefix(s, "/ip4/127.") || strings.HasPrefix(s, "/ip6/::1/"):
			return 2
		case strings.Contains(s, "/p2p-circuit"):
			return 1
		}
		return 0
	}
	slices.SortStableFunc(addrs, func(a, b string) int { return rank(a) - rank(b) })
	for _, a := range addrs {
		if m, err := ma.NewMultiaddr(strings.TrimSuffix(a, "/p2p/"+n.PeerID.String())); err == nil {
			inv.Addrs = append(inv.Addrs, m.Bytes())
		}
	}
	text, err := inv.Encode(0)
	if err != nil {
		return "", err
	}
	return text, n.save()
}

type invite struct {
	gid   string
	token []byte
	pid   peer.ID
	addrs []string
}

func parseInvite(text string) (invite, error) {
	var in invite
	inv, err := link.DecodeInvite(text)
	if err != nil {
		return in, err
	}
	if in.pid, err = peer.IDFromBytes(inv.Peer); err != nil {
		return in, errors.New("damaged invitation")
	}
	in.gid, in.token = hex.EncodeToString(inv.Group[:]), inv.Token[:]
	for _, a := range inv.Addrs {
		if m, err := ma.NewMultiaddrBytes(a); err == nil {
			in.addrs = append(in.addrs, m.String()+"/p2p/"+in.pid.String())
		}
	}
	return in, nil
}

// JoinGroup redeems an invitation. The inviter must be online.
func (n *Node) JoinGroup(link string) (Group, error) {
	if n.readOnly() {
		return Group{}, ErrReadOnly
	}
	in, err := parseInvite(link)
	if err != nil {
		return Group{}, err
	}
	h, _, _ := n.network()
	// A proxy must not be bypassed by a name that is resolved locally.
	for _, a := range in.addrs {
		if n.Proxy() != "" && strings.HasPrefix(a, "/dns") {
			continue
		}
		if info, err := peer.AddrInfoFromString(a); err == nil && info.ID == in.pid {
			h.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.TempAddrTTL)
		}
	}
	// For a channel this key replaces our identity in the log; for a group it is dropped.
	pseudo, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return Group{}, err
	}
	n.joinKeys.Store(in.gid, pseudo)
	defer n.joinKeys.Delete(in.gid)
	if err := n.callGroup(in.gid, in.pid, grouplog.OpJoin, in.token); err != nil {
		return Group{}, fmt.Errorf("could not join: %w", err)
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	if err := n.setGroupFlags(in.gid, false, false); err != nil {
		return Group{}, err
	}
	l, err := n.find(in.gid)
	if err != nil {
		return Group{}, errors.New("the invitation was not accepted")
	}
	return n.describe(l), n.save()
}

// ---- replication ----

// replica is one group as seen in a session with one peer.
type replica struct {
	n       *Node
	gid     string
	peerKey []byte
	// pending collects a group we do not know until the session shows we may have it.
	pending *grouplog.Log
	fresh   []string // IDs of new messages
}

func (n *Node) replica(gid string, key []byte) (*replica, error) {
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	if err := n.loadGroups(); err != nil {
		return nil, err
	}
	r := &replica{n: n, gid: gid, peerKey: key}
	if n.groups[gid] == nil {
		r.pending = grouplog.New()
	}
	return r, nil
}

func (r *replica) log() *grouplog.Log {
	if r.pending != nil {
		return r.pending
	}
	return r.n.groups[r.gid]
}

func (r *replica) Recent() []string {
	r.n.groupMu.Lock()
	defer r.n.groupMu.Unlock()
	return r.log().Recent(grouplog.HaveLimit)
}

func (r *replica) Buckets() []byte {
	r.n.groupMu.Lock()
	defer r.n.groupMu.Unlock()
	return r.log().Buckets()
}

// Missing never hands a removed peer anything written after its removal.
func (r *replica) Missing(have []string, buckets []byte) []grouplog.Event {
	r.n.groupMu.Lock()
	defer r.n.groupMu.Unlock()
	l := r.log()
	if l.Len() == 0 {
		return nil
	}
	if l.State().Role(r.peerKey) == grouplog.None {
		return l.Removal(r.peerKey)
	}
	return l.MissingFor(have, buckets)
}

func (r *replica) Add(events []grouplog.Event) error {
	r.n.groupMu.Lock()
	defer r.n.groupMu.Unlock()
	l := r.log()
	stored := false
	for _, e := range events {
		added, err := l.Add(e)
		if err != nil {
			return err
		}
		if l.ID() != r.gid {
			return errors.New("events of another group")
		}
		if added && r.pending == nil {
			if err := r.n.storeEvent(r.gid, e); err != nil {
				return err
			}
			stored = true
			r.fresh = append(r.fresh, e.ID())
		}
	}
	if stored {
		// Added again after leaving: show the group.
		if _, key, err := r.n.signer(l); err == nil {
			if role := l.State().Role(key); role != grouplog.None && role != grouplog.Owner && r.n.groupFlag(r.gid, "hidden") {
				if err := r.n.setGroupFlags(r.gid, false, false); err != nil {
					return err
				}
			}
		}
		return r.n.save()
	}
	return nil
}

// commit keeps a new group if both we and the peer are its members.
func (r *replica) commit() error {
	if r.pending == nil {
		return nil
	}
	n := r.n
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	key, err := n.groupKey()
	if err != nil {
		return err
	}
	l := r.pending
	if l.Len() == 0 || l.State().Role(r.peerKey) == grouplog.None {
		return errors.New("not a member of the group")
	}
	// A channel knows us only by the pseudonym we joined with.
	var pseudo crypto.PrivKey
	if l.State().Role(key) == grouplog.None {
		if v, ok := n.joinKeys.Load(r.gid); ok && l.Channel() {
			pk := v.(crypto.PrivKey)
			if raw, err := pk.GetPublic().Raw(); err == nil && l.State().Role(raw) != grouplog.None {
				pseudo = pk
			}
		}
		if pseudo == nil {
			return errors.New("not a member of the group")
		}
	}
	if n.groups[r.gid] != nil {
		return nil // another session was quicker
	}
	if pseudo != nil {
		blob, err := crypto.MarshalPrivateKey(pseudo)
		if err != nil {
			return err
		}
		if _, err := n.DB.Exec("INSERT OR REPLACE INTO chan_keys (gid, key) VALUES (?, ?)", r.gid, blob); err != nil {
			return err
		}
	}
	for _, e := range l.Missing(nil) {
		if err := n.storeEvent(r.gid, e); err != nil {
			return err
		}
	}
	n.groups[r.gid] = l
	return n.save()
}

// announce reports what a session brought.
func (r *replica) announce() {
	n := r.n
	var events []Event
	n.groupMu.Lock()
	l := n.groups[r.gid]
	var key []byte
	var err error
	if l != nil {
		_, key, err = n.signer(l)
	}
	if l != nil && err == nil {
		switch {
		case r.pending != nil && l == r.pending:
			state := l.State()
			events = append(events, Event{Kind: EventNotice, Text: "[INFO] You are now in the group #" + state.Name})
			if state.Welcome != "" {
				events = append(events, Event{Kind: EventNotice, Text: "[INFO] Welcome: " + safe.Text(state.Welcome, 400)})
			}
		case len(r.fresh) > 0 && l.State().Role(key) == grouplog.None:
			events = append(events, Event{Kind: EventNotice, Text: "[WARN] You are no longer in the group #" + l.State().Name})
		default:
			for _, e := range l.Entries() {
				if e.Type != grouplog.Posted && e.Type != grouplog.Polled || !slices.Contains(r.fresh, e.ID) {
					continue
				}
				msg := n.message(r.gid, e)
				if e.Type == grouplog.Polled {
					msg.Text = pollText(e, nil)
				}
				if msg.Outgoing {
					continue
				}
				c, err := n.contactWhere("peer_id = ?", mustPeer(e.Author))
				if err != nil {
					c = Contact{PeerID: mustPeer(e.Author)}
				}
				events = append(events, Event{Kind: EventMessage, Contact: c, Message: msg})
			}
		}
	}
	n.groupMu.Unlock()
	// The receiver of events may call back into the node, so the lock is released first.
	for _, e := range events {
		n.emit(e)
	}
}

func mustPeer(key []byte) string {
	pid, err := keyPeer(key)
	if err != nil {
		return ""
	}
	return pid.String()
}

// callGroup replicates one group with one peer.
func (n *Node) callGroup(gid string, pid peer.ID, op string, token []byte) error {
	ctx, cancel := context.WithTimeout(n.ctx, DeliveryTimeout)
	defer cancel()
	key, err := peerKey(pid)
	if err != nil {
		return err
	}
	r, err := n.replica(gid, key)
	if err != nil {
		return err
	}
	n.groupMu.Lock()
	if l := n.groups[gid]; l != nil {
		r.peerKey = n.logKey(l, key) // a channel subscriber is known by its pseudonym
	}
	n.groupMu.Unlock()
	h, kad, _ := n.network()
	c, err := n.contactWhere("peer_id = ?", pid.String())
	if err != nil {
		c = Contact{PeerID: pid.String()}
	}
	if c.Blocked {
		return errors.New("contact is blocked")
	}
	n.resolve(ctx, h, kad, c, pid)
	stream, err := h.NewStream(network.WithAllowLimitedConn(ctx, "group"), pid, groupProtocol)
	if err != nil {
		return fmt.Errorf("peer unreachable: %w", err)
	}
	defer stream.Reset()
	extend := func() { stream.SetDeadline(time.Now().Add(StreamTimeout)) }
	extend()
	layer, err := n.layerConfig(groupProtocol, n.PeerID, pid, pid)
	if err != nil {
		return err
	}
	secure, err := pq.Client(stream, layer)
	if err != nil {
		return err
	}
	req := grouplog.Request{Op: op, Group: gid, Token: token}
	if v, ok := n.joinKeys.Load(gid); ok && op == grouplog.OpJoin {
		k := v.(crypto.PrivKey)
		if raw, err := k.GetPublic().Raw(); err == nil {
			if sig, err := k.Sign(grouplog.JoinMessage(gid, token)); err == nil {
				req.Key, req.Sig = raw, sig
			}
		}
	}
	if err := grouplog.Call(secure, req, r, extend); err != nil {
		return err
	}
	if err := r.commit(); err != nil {
		return err
	}
	r.announce()
	return stream.Close()
}

func (n *Node) handleGroup(stream network.Stream) {
	if !n.begin() {
		stream.Reset()
		return
	}
	defer n.wg.Done()
	pid := stream.Conn().RemotePeer()
	if !n.acquireStream(pid) {
		stream.Reset()
		return
	}
	defer n.releaseStream(pid)
	if err := n.serveGroup(stream, pid); err != nil {
		stream.Reset()
		return
	}
	stream.Close()
}

// redeem uses up an invitation and adds the peer. It returns the key the peer has in
// the log: its identity in a group, a pseudonym of its own choosing in a channel.
// Callers hold groupMu.
func (n *Node) redeem(l *grouplog.Log, req grouplog.Request, key []byte) ([]byte, error) {
	token := req.Token
	hash := sha256.Sum256(token)
	var expires int64
	err := n.DB.QueryRow("SELECT expires FROM group_invites WHERE hash = ? AND gid = ?", hash[:], l.ID()).Scan(&expires)
	if err != nil || time.Now().Unix() > expires {
		return nil, errors.New("invalid or expired invitation")
	}
	var bound []byte
	if err := n.DB.QueryRow("SELECT key FROM group_invite_keys WHERE hash = ?", hash[:]).Scan(&bound); err == nil && !bytes.Equal(bound, key) {
		return nil, errors.New("invitation is for someone else") // stays valid for its owner
	}
	switch {
	case l.State().Role(key) != grouplog.None:
		// Already in the log (a group member, or staff of a channel).
	case l.Channel():
		pub, err := crypto.UnmarshalEd25519PublicKey(req.Key)
		if err != nil {
			return nil, errors.New("a channel needs a subscriber key")
		}
		if ok, err := pub.Verify(grouplog.JoinMessage(l.ID(), token), req.Sig); err != nil || !ok {
			return nil, errors.New("bad proof of the subscriber key")
		}
		if l.State().Role(req.Key) != grouplog.None {
			return nil, errors.New("subscriber key in use")
		}
		if err := n.write(l, grouplog.Body{Type: grouplog.Joined, Subject: req.Key}); err != nil {
			return nil, err
		}
		// The only place where a subscriber's identity and pseudonym meet; never replicated.
		if _, err := n.DB.Exec("INSERT OR REPLACE INTO channel_subs (gid, peer, pseudo) VALUES (?, ?, ?)", l.ID(), key, req.Key); err != nil {
			return nil, err
		}
		key = req.Key
	default:
		if err := n.write(l, grouplog.Body{Type: grouplog.Joined, Subject: key}); err != nil {
			return nil, err
		}
	}
	if _, err := n.DB.Exec("DELETE FROM group_invite_keys WHERE hash = ?", hash[:]); err != nil {
		return nil, err
	}
	if _, err := n.DB.Exec("DELETE FROM group_invites WHERE hash = ?", hash[:]); err != nil {
		return nil, err
	}
	return key, n.save()
}

func (n *Node) serveGroup(stream network.Stream, pid peer.ID) error {
	c, err := n.contactWhere("peer_id = ?", pid.String())
	if err != nil && !errors.Is(err, ErrContactNotFound) {
		return err
	}
	if c.Blocked || !n.groupLimit.Allow(pid.String(), time.Now()) {
		return errors.New("refused")
	}
	extend := func() { stream.SetDeadline(time.Now().Add(StreamTimeout)) }
	extend()
	layer, err := n.layerConfig(groupProtocol, pid, n.PeerID, pid)
	if err != nil {
		return err
	}
	secure, err := pq.Server(stream, layer)
	if err != nil {
		return err
	}
	req, err := grouplog.ReadRequest(secure)
	if err != nil {
		return err
	}
	theirs, err := peerKey(pid)
	if err != nil {
		return err
	}
	r, err := n.replica(req.Group, theirs)
	if err != nil {
		return err
	}
	// The same answer for an unknown group and a stranger, so that neither is revealed.
	refuse := func() error { return grouplog.Refuse(secure, "not available") }

	switch req.Op {
	case grouplog.OpJoin:
		if r.pending != nil {
			return refuse()
		}
		n.groupMu.Lock()
		eff, err := n.redeem(n.groups[req.Group], req, theirs)
		n.groupMu.Unlock()
		if err != nil {
			return refuse()
		}
		r.peerKey = eff
	case grouplog.OpSync:
		if r.pending != nil {
			// A group we do not know is accepted from saved contacts only.
			if c.Name == "" {
				return refuse()
			}
			break
		}
		n.groupMu.Lock()
		l := n.groups[req.Group]
		eff := n.logKey(l, theirs) // a channel subscriber is known by its pseudonym
		_, mine, serr := n.signer(l)
		member := l.State().Role(eff) != grouplog.None
		inside := serr == nil && l.State().Role(mine) != grouplog.None
		var removal []grouplog.Event
		if !member {
			removal = l.Removal(eff)
		}
		n.groupMu.Unlock()
		r.peerKey = eff
		switch {
		case !member && len(removal) > 0:
			return grouplog.Close(secure, removal, extend)
		case !member, !inside && c.Name == "":
			return refuse()
		}
	default:
		return refuse()
	}
	if err := grouplog.Serve(secure, req, r, extend); err != nil {
		return err
	}
	if err := r.commit(); err != nil {
		return err
	}
	r.announce()
	return nil
}

// syncGroups replicates every group with its other members.
func (n *Node) syncGroups() {
	type job struct {
		gid     string
		pid     peer.ID
		leaving bool
		forget  []byte // a removed subscriber that has now been told
	}
	var jobs []job
	n.groupMu.Lock()
	if err := n.loadGroups(); err != nil {
		n.groupMu.Unlock()
		n.emit(Event{Kind: EventWarning, Text: "failed to load groups: " + safe.Text(err.Error(), 150)})
		return
	}
	for gid, l := range n.groups {
		state := l.State()
		leaving := n.groupFlag(gid, "leaving")
		_, mine, err := n.signer(l)
		if err != nil || state.Role(mine) == grouplog.None && !leaving {
			continue
		}
		for _, m := range state.Members {
			// In a channel everybody talks only to moderators and above. Subscribers are
			// pseudonyms with no address, and they never learn about each other.
			if state.Channel && m.Role < grouplog.Moderator {
				continue
			}
			if pid, err := keyPeer(m.Key); err == nil && pid != n.PeerID {
				jobs = append(jobs, job{gid, pid, leaving, nil})
			}
		}
		// Staff that took subscriptions push to their subscribers; nobody else knows them.
		if state.Channel && state.Role(mine) >= grouplog.Moderator {
			rows, err := n.DB.Query("SELECT peer, pseudo FROM channel_subs WHERE gid = ?", gid)
			if err != nil {
				continue
			}
			for rows.Next() {
				var peerRaw, pseudo []byte
				if rows.Scan(&peerRaw, &pseudo) != nil {
					continue
				}
				pid, err := keyPeer(peerRaw)
				if err != nil {
					continue
				}
				j := job{gid: gid, pid: pid}
				if state.Role(pseudo) == grouplog.None {
					j.forget = peerRaw
				}
				jobs = append(jobs, j)
			}
			rows.Close()
		}
	}
	n.groupMu.Unlock()

	var wg sync.WaitGroup
	slots := make(chan struct{}, groupParallel)
	for _, j := range jobs {
		if n.ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			// Unreachable members are normal; the next round tries again.
			if n.callGroup(j.gid, j.pid, grouplog.OpSync, nil) != nil {
				return
			}
			switch {
			case j.leaving:
				n.groupMu.Lock()
				if n.setGroupFlags(j.gid, true, false) == nil {
					n.save()
				}
				n.groupMu.Unlock()
			case j.forget != nil:
				n.groupMu.Lock()
				if _, err := n.DB.Exec("DELETE FROM channel_subs WHERE gid = ? AND peer = ?", j.gid, j.forget); err == nil {
					n.save()
				}
				n.groupMu.Unlock()
			}
		}()
	}
	wg.Wait()
}

func (n *Node) groupLoop() {
	defer n.wg.Done()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-timer.C:
		case <-n.groupWake:
		}
		n.syncGroups()
		timer.Reset(groupInterval)
	}
}
