package core

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"

	"gramium/internal/keyring"
	"gramium/internal/safe"
	"gramium/internal/seal"
)

// A mailbox is a saved contact's always-on node. It keeps sealed messages for its own
// contacts while they are offline. It sees who writes to whom and when, not the text.
const (
	mailboxProtocol = protocol.ID("/gramium/mailbox/1.0.0")
	mailInterval    = time.Minute
	// A new sealing key every few days; the old one stays valid for as long as a
	// sender may still hold it (outbox lifetime plus margin), then is deleted.
	mailRotateEvery = 3 * 24 * time.Hour
	mailKeyKeep     = outboxTTL + 2*time.Hour
	maxMailboxes    = 3
	mailPerUser     = 100
	mailTotal       = 1000
)

type mailRequest struct {
	Op   string  `json:"op"` // put, get or ack
	To   string  `json:"to,omitempty"`
	Blob []byte  `json:"blob,omitempty"`
	IDs  []int64 `json:"ids,omitempty"`
}

type mailReply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	ID    int64  `json:"id,omitempty"`
	Blob  []byte `json:"blob,omitempty"`
}

func writeJSON(s network.Stream, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFrame(s, data)
}

func readJSON(s network.Stream, v any) error {
	data, err := readFrame(s, maxFrameSize)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// The sender is not part of the context: a mailbox must not learn it, and the
// recipient learns it only from inside the sealed block (see sealedMail).
func mailContext(to string) []byte { return []byte("gramium mail v2|" + to) }

// sealedMail is what gets sealed: the sender's ID travels inside, covered by the
// sender's signature, so the mailbox sees neither who wrote nor who may read it.
type sealedMail struct {
	From string          `json:"from"`
	Env  json.RawMessage `json:"env"`
}

// mailRingLocked loads the sealing keys, creating them (or upgrading the single
// key of older builds) on first use. The caller holds mailMu.
func (n *Node) mailRingLocked() (*keyring.Ring, error) {
	now := time.Now()
	if v := n.setting("mail_ring"); v != "" {
		return keyring.Parse(v, nil, now)
	}
	var key []byte
	if v := n.setting("mail_private"); v != "" {
		var err error
		if key, err = base64.StdEncoding.DecodeString(v); err != nil {
			return nil, err
		}
	} else {
		var err error
		if key, err = seal.NewPrivate(); err != nil {
			return nil, err
		}
	}
	ring := keyring.New(key, now)
	if err := n.setSetting("mail_ring", ring.Encode()); err != nil {
		return nil, err
	}
	return ring, n.setSetting("mail_private", "")
}

// mailKey is the private key that senders use now.
func (n *Node) mailKey() ([]byte, error) {
	n.mailMu.Lock()
	defer n.mailMu.Unlock()
	ring, err := n.mailRingLocked()
	if err != nil {
		return nil, err
	}
	return ring.Current, nil
}

// mailKeys lists keys that may still open arriving mail, current first.
func (n *Node) mailKeys() ([][]byte, error) {
	n.mailMu.Lock()
	defer n.mailMu.Unlock()
	ring, err := n.mailRingLocked()
	if err != nil {
		return nil, err
	}
	return ring.Keys(), nil
}

// rotateMailKey replaces the sealing key when forced or due, and deletes retired
// keys that no message can still be sealed to. Contacts learn the new public key
// with our next message to them; mail sealed to the old key still opens until it
// is pruned, which is also when that mail loses any chance of being read later.
func (n *Node) rotateMailKey(force bool) error {
	n.mailMu.Lock()
	ring, err := n.mailRingLocked()
	if err != nil {
		n.mailMu.Unlock()
		return err
	}
	now := time.Now()
	changed := ring.Prune(now, mailKeyKeep) > 0
	rotated := false
	if force || ring.Due(now, mailRotateEvery) {
		next, err := seal.NewPrivate()
		if err != nil {
			n.mailMu.Unlock()
			return err
		}
		ring.Rotate(next, now)
		changed, rotated = true, true
	}
	if changed {
		err = n.setSetting("mail_ring", ring.Encode())
	}
	n.mailMu.Unlock()
	if err != nil || !rotated {
		return err
	}
	return n.loadMail()
}

// RotateMailKey starts a new sealing key now.
func (n *Node) RotateMailKey() error { return n.rotateMailKey(true) }

func (n *Node) mailboxIDs() []string {
	var ids []string
	json.Unmarshal([]byte(n.setting("mailboxes")), &ids)
	return ids
}

// Mailboxes are the contacts whose nodes hold messages for us.
func (n *Node) Mailboxes() []Contact {
	var out []Contact
	for _, id := range n.mailboxIDs() {
		if c, err := n.contactWhere("peer_id = ?", id); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// loadMail puts the sealing key and mailbox list into the profile sent to contacts.
func (n *Node) loadMail() error {
	private, err := n.mailKey()
	if err != nil {
		return err
	}
	public, err := seal.Public(private)
	if err != nil {
		return err
	}
	var boxes []string
	for _, c := range n.Mailboxes() {
		if c.Addr != "" {
			boxes = append(boxes, c.Addr)
		} else {
			boxes = append(boxes, c.PeerID)
		}
	}
	n.metaMu.Lock()
	defer n.metaMu.Unlock()
	n.myMeta.Mailboxes = boxes
	n.myMeta.SealKey = ""
	if len(boxes) > 0 {
		n.myMeta.SealKey = base64.StdEncoding.EncodeToString(public)
	}
	return nil
}

// SetMailbox adds or removes a saved contact from our mailboxes. Contacts learn
// about it with our next message to them.
func (n *Node) SetMailbox(identifier string, add bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	if c.Name == "" || c.PeerID == "" {
		return errors.New("save the contact first")
	}
	ids := slices.DeleteFunc(n.mailboxIDs(), func(id string) bool { return id == c.PeerID })
	if add {
		if len(ids) >= maxMailboxes {
			return fmt.Errorf("at most %d mailboxes", maxMailboxes)
		}
		ids = append(ids, c.PeerID)
	}
	data, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	if err := n.setSetting("mailboxes", string(data)); err != nil {
		return err
	}
	return n.loadMail()
}

// MailServe reports whether this node holds mail for its contacts. Off by default.
func (n *Node) MailServe() bool { return n.setting("mail_serve") == "on" }

func (n *Node) SetMailServe(on bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	value := "off"
	if on {
		value = "on"
	}
	return n.setSetting("mail_serve", value)
}

// MailStored counts the messages held for others.
func (n *Node) MailStored() (count int) {
	n.DB.QueryRow("SELECT COUNT(*) FROM mailbox").Scan(&count)
	return count
}

// storeContactMail remembers how to reach a contact while it is offline.
func (n *Node) storeContactMail(contactID int64, m *PeerMeta) error {
	key, err := base64.StdEncoding.DecodeString(m.SealKey)
	var boxes []string
	for _, b := range m.Mailboxes {
		if len(boxes) == maxMailboxes || len(b) > 256 {
			break
		}
		if _, err := mailboxInfo(b); err == nil {
			boxes = append(boxes, b)
		}
	}
	if err != nil || len(key) != seal.PublicSize || len(boxes) == 0 {
		_, err = n.DB.Exec("DELETE FROM contact_mail WHERE contact_id = ?", contactID)
		return err
	}
	data, err := json.Marshal(boxes)
	if err != nil {
		return err
	}
	_, err = n.DB.Exec("INSERT OR REPLACE INTO contact_mail (contact_id, seal_key, boxes) VALUES (?, ?, ?)", contactID, key, string(data))
	return err
}

// mailboxInfo reads a mailbox given as a multiaddress or a bare peer ID.
func mailboxInfo(s string) (peer.AddrInfo, error) {
	if pid, err := peer.Decode(s); err == nil {
		return peer.AddrInfo{ID: pid}, nil
	}
	info, err := peer.AddrInfoFromString(s)
	if err != nil {
		return peer.AddrInfo{}, err
	}
	return *info, nil
}

// openMailbox connects to a mailbox node and opens a stream.
func (n *Node) openMailbox(ctx context.Context, box string) (network.Stream, error) {
	h, _, _ := n.network()
	return n.openMailboxAs(ctx, h, box)
}

// throwaway builds a short-lived host with a random identity and the same
// transport (direct or proxied) as the main one. It never listens.
func (n *Node) throwaway() (host.Host, error) {
	dial, err := proxyDial(n.Proxy())
	if err != nil {
		return nil, err
	}
	opts := []libp2p.Option{
		libp2p.RandomIdentity,
		libp2p.Security(noise.ID, noise.New),
		libp2p.NoListenAddrs,
		libp2p.EnableRelay(),
	}
	if dial != nil {
		opts = append(opts, libp2p.Transport(proxyTransportConstructor(dial)))
	} else {
		opts = append(opts, libp2p.Transport(tcp.NewTCPTransport))
	}
	return libp2p.New(opts...)
}

// openMailboxAs connects to a mailbox node from h and opens a stream. Addresses
// are looked up with the main host and copied over.
func (n *Node) openMailboxAs(ctx context.Context, from host.Host, box string) (network.Stream, error) {
	info, err := mailboxInfo(box)
	if err != nil {
		return nil, err
	}
	if info.ID == n.PeerID {
		return nil, errors.New("own node")
	}
	h, kad, _ := n.network()
	n.resolve(ctx, h, kad, Contact{Addr: box, PeerID: info.ID.String()}, info.ID)
	if from != h {
		from.Peerstore().AddAddrs(info.ID, h.Peerstore().Addrs(info.ID), peerstore.TempAddrTTL)
	}
	s, err := from.NewStream(network.WithAllowLimitedConn(ctx, "mail"), info.ID, mailboxProtocol)
	if err != nil {
		return nil, err
	}
	return s, s.SetDeadline(time.Now().Add(StreamTimeout))
}

// deposit leaves a message in one of the recipient's mailboxes.
func (n *Node) deposit(c Contact, env envelope) error {
	var key []byte
	var list string
	err := n.DB.QueryRow("SELECT seal_key, boxes FROM contact_mail WHERE contact_id = ?", c.ID).Scan(&key, &list)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("the contact has no mailbox")
	}
	if err != nil {
		return err
	}
	var boxes []string
	if err := json.Unmarshal([]byte(list), &boxes); err != nil {
		return err
	}
	inner, err := json.Marshal(env)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(sealedMail{From: n.PeerID.String(), Env: inner})
	if err != nil {
		return err
	}
	psk, err := n.sharedKey(c.PeerID)
	if err != nil {
		return err
	}
	blob, err := seal.Seal(key, n.PrivKey.Sign, mailContext(c.PeerID), psk, plain)
	if err != nil {
		return err
	}
	// Sealed sender: deposits come from a throwaway identity, so a mailbox cannot
	// tell who writes to whom, nor link two deposits to one sender.
	tmp, err := n.throwaway()
	if err != nil {
		return err
	}
	defer tmp.Close()
	ctx, cancel := context.WithTimeout(n.ctx, DeliveryTimeout)
	defer cancel()
	err = errors.New("no mailbox answered")
	delivered := 0
	// Every mailbox gets a copy: if one is gone for good, the others still hold the
	// message. The recipient remembers message IDs, so copies show up once.
	for _, box := range boxes {
		s, openErr := n.openMailboxAs(ctx, tmp, box)
		if openErr != nil {
			continue
		}
		var reply mailReply
		sendErr := writeJSON(s, mailRequest{Op: "put", To: c.PeerID, Blob: blob})
		if sendErr == nil {
			sendErr = readJSON(s, &reply)
		}
		s.Close()
		if sendErr == nil && reply.OK {
			delivered++
			continue
		}
		if reply.Error != "" {
			err = errors.New("mailbox refused: " + safe.Text(reply.Error, 100))
		}
	}
	if delivered > 0 {
		return nil
	}
	return err
}

func (n *Node) handleMailbox(s network.Stream) {
	if !n.begin() {
		s.Reset()
		return
	}
	defer n.wg.Done()
	remote := s.Conn().RemotePeer()
	if !n.acquireStream(remote) {
		s.Reset()
		return
	}
	defer n.releaseStream(remote)
	if !n.mailLimit.Allow(remote.String(), time.Now()) || s.SetDeadline(time.Now().Add(StreamTimeout)) != nil {
		s.Reset()
		return
	}
	var req mailRequest
	if err := readJSON(s, &req); err != nil {
		s.Reset()
		return
	}
	var err error
	switch req.Op {
	case "put":
		// Senders are anonymous, so the limit is per recipient, not per connection.
		if !n.mailLimit.Allow("to:"+req.To, time.Now()) {
			err = errors.New("too many deposits")
		} else {
			err = n.hold(req.To, req.Blob)
		}
		if err != nil {
			err = writeJSON(s, mailReply{Error: err.Error()})
		} else {
			err = writeJSON(s, mailReply{OK: true})
		}
	case "get":
		err = n.hand(s, remote.String())
	case "ack":
		// Only the recipient, proven by the connection, can delete its mail.
		for _, id := range req.IDs[:min(len(req.IDs), mailPerUser)] {
			if _, err = n.DB.Exec("DELETE FROM mailbox WHERE id = ? AND recipient = ?", id, remote.String()); err != nil {
				break
			}
		}
		if err == nil {
			err = n.save()
		}
		if err == nil {
			err = writeJSON(s, mailReply{OK: true})
		}
	default:
		err = errors.New("unknown request")
	}
	if err != nil {
		s.Reset()
		return
	}
	s.Close()
}

// hold stores a message for one of our contacts.
func (n *Node) hold(to string, blob []byte) error {
	if !n.MailServe() {
		return errors.New("this node is not a mailbox")
	}
	if len(blob) == 0 || len(blob) > seal.MaxSealed {
		return errors.New("message too large")
	}
	if c, err := n.contactWhere("peer_id = ?", to); err != nil || c.Name == "" || c.Blocked {
		return errors.New("no mailbox for this recipient")
	}
	n.dropOldMail()
	var total, forUser int
	if err := n.DB.QueryRow(`SELECT COUNT(*), COALESCE(SUM(recipient = ?), 0) FROM mailbox`, to).Scan(&total, &forUser); err != nil {
		return err
	}
	if total >= mailTotal || forUser >= mailPerUser {
		return errors.New("mailbox is full")
	}
	if _, err := n.DB.Exec("INSERT INTO mailbox (recipient, sender, blob, received) VALUES (?, '', ?, ?)",
		to, blob, time.Now().Unix()); err != nil {
		return err
	}
	return n.save()
}

// hand sends the recipient its messages, then an empty reply.
func (n *Node) hand(s network.Stream, recipient string) error {
	rows, err := n.DB.Query("SELECT id, blob FROM mailbox WHERE recipient = ? ORDER BY id LIMIT 20", recipient)
	if err != nil {
		return err
	}
	var items []mailReply
	for rows.Next() {
		item := mailReply{OK: true}
		if err := rows.Scan(&item.ID, &item.Blob); err != nil {
			rows.Close()
			return err
		}
		items = append(items, item)
	}
	rows.Close()
	for _, item := range append(items, mailReply{OK: true}) {
		if err := writeJSON(s, item); err != nil {
			return err
		}
	}
	return nil
}

func (n *Node) dropOldMail() {
	cutoff := time.Now().Add(-outboxTTL).Unix()
	n.DB.Exec("DELETE FROM mailbox WHERE received < ?", cutoff)
	n.DB.Exec("DELETE FROM mail_seen WHERE received < ?", cutoff-3600)
}

// fetchMail collects messages from our mailboxes.
func (n *Node) fetchMail() {
	for _, box := range n.Mailboxes() {
		address := box.Addr
		if address == "" {
			address = box.PeerID
		}
		if err := n.fetchFrom(address); err != nil && n.ctx.Err() == nil {
			n.emit(Event{Kind: EventWarning, Text: "mailbox " + box.ShortLabel() + ": " + safe.Text(err.Error(), 150)})
		}
	}
}

func (n *Node) fetchFrom(box string) error {
	ctx, cancel := context.WithTimeout(n.ctx, DeliveryTimeout)
	defer cancel()
	s, err := n.openMailbox(ctx, box)
	if err != nil {
		return nil // the mailbox is offline; try again later
	}
	defer s.Close()
	if err := writeJSON(s, mailRequest{Op: "get"}); err != nil {
		return err
	}
	var done []int64
	for range mailPerUser {
		var item mailReply
		if err := readJSON(s, &item); err != nil {
			return err
		}
		if item.ID == 0 {
			break
		}
		err := n.openMail(item.Blob)
		if errors.Is(err, errKeepMail) {
			continue // try again on the next round
		}
		if err != nil {
			n.emit(Event{Kind: EventWarning, Text: "a message from the mailbox was dropped: " + safe.Text(err.Error(), 150)})
		}
		done = append(done, item.ID)
	}
	if len(done) == 0 {
		return nil
	}
	ack, err := n.openMailbox(ctx, box)
	if err != nil {
		return err
	}
	defer ack.Close()
	var reply mailReply
	if err := writeJSON(ack, mailRequest{Op: "ack", IDs: done}); err != nil {
		return err
	}
	return readJSON(ack, &reply)
}

var errKeepMail = errors.New("message kept in the mailbox")

// openMail decrypts one message, checks its author and age, and stores it once.
func (n *Node) openMail(blob []byte) error {
	keys, err := n.mailKeys()
	if err != nil {
		return err
	}
	contacts, err := n.Contacts()
	if err != nil {
		return err
	}
	// The sender is unknown until the block is open, and the shared key that
	// protects it depends on the sender: try each contact. A block that opens
	// under a key is bound to that contact; its signature is checked below.
	var plain []byte
	var digest, sig []byte
	var pid peer.ID
	var opened *sealedMail
	for _, c := range contacts {
		if c.Name == "" {
			continue
		}
		cid, err := peer.Decode(c.PeerID)
		if err != nil {
			continue
		}
		psk, err := n.sharedKey(c.PeerID)
		if err != nil {
			continue
		}
		for _, private := range keys {
			plain, err = seal.Open(private, func(msg, s []byte) bool {
				digest, sig = msg, s
				return true // checked once the sender is known
			}, mailContext(n.PeerID.String()), psk, blob)
			if err != nil {
				continue
			}
			var sm sealedMail
			if json.Unmarshal(plain, &sm) != nil || sm.From != c.PeerID {
				plain = nil
				continue
			}
			public, perr := cid.ExtractPublicKey()
			if perr != nil {
				plain = nil
				continue
			}
			if ok, verr := public.Verify(digest, sig); verr != nil || !ok {
				plain = nil
				continue
			}
			pid, opened = cid, &sm
			break
		}
		if opened != nil {
			if c.Blocked {
				return nil
			}
			break
		}
	}
	if opened == nil {
		return errors.New("mail is not from a contact")
	}
	plain = opened.Env
	var env envelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return err
	}
	if err := env.check(); err != nil {
		return err
	}
	age := time.Since(time.Unix(env.Time, 0))
	if env.ID == "" || age > outboxTTL+time.Hour || age < -time.Hour {
		return errors.New("stale message")
	}
	// Remembered separately, so that a replay cannot bring back a deleted message.
	var seen int
	if err := n.DB.QueryRow("SELECT COUNT(*) FROM mail_seen WHERE peer = ? AND msg_id = ?", pid.String(), env.ID).Scan(&seen); err != nil {
		return err
	}
	if seen > 0 {
		return nil
	}
	if err := n.store(pid, nil, env); err != nil {
		return fmt.Errorf("%w: %v", errKeepMail, err)
	}
	if _, err := n.DB.Exec("INSERT OR IGNORE INTO mail_seen (peer, msg_id, received) VALUES (?, ?, ?)",
		pid.String(), env.ID, time.Now().Unix()); err != nil {
		return err
	}
	return n.save()
}

func (n *Node) mailLoop() {
	defer n.wg.Done()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-timer.C:
		}
		if err := n.rotateMailKey(false); err != nil && n.ctx.Err() == nil {
			n.emit(Event{Kind: EventWarning, Text: "mail key rotation: " + safe.Text(err.Error(), 150)})
		}
		n.fetchMail()
		n.dropOldMail()
		timer.Reset(mailInterval)
	}
}
