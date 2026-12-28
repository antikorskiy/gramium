package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"gramium/internal/identity"
	"gramium/internal/pq"
	"gramium/internal/safe"
)

// Protocol 3.0.0 runs inside Noise: a second authenticated encryption layer (internal/pq), then, inside it:
// meta line, meta reply, one frame with a JSON envelope, and an ACK byte after the receiver saved it.
// Older protocol versions are not accepted, so there is nothing to downgrade to.
const (
	protocolID protocol.ID = "/gramium/3.0.0"

	MaxMessageSize    = 8192
	maxFrameSize      = 65536
	maxHandshakeSize  = 32768 // room for the profile and MaxHeaders headers, JSON-escaped
	StreamTimeout     = 30 * time.Second
	DeliveryTimeout   = 60 * time.Second
	MaxStreamsPerPeer = 5
	// Incoming messages per 10 seconds, per peer and in total.
	MaxMessagesPerPeer = 10
	maxMessagesTotal   = 60

	outboxInterval = 30 * time.Second
	outboxTTL      = 7 * 24 * time.Hour
	ackByte        = 0x06
)

// layerConfig builds the second layer for a stream with remote. The expected identity
// is taken from the peer ID itself, not from what Noise reports.
func (n *Node) layerConfig(proto protocol.ID, initiator, responder, remote peer.ID) (pq.Config, error) {
	public, err := remote.ExtractPublicKey()
	if err != nil {
		return pq.Config{}, fmt.Errorf("peer ID carries no public key: %w", err)
	}
	psk, err := n.sharedKey(remote.String())
	if err != nil {
		return pq.Config{}, err
	}
	return pq.Config{
		Context: []byte(string(proto) + "|" + initiator.String() + "|" + responder.String()),
		PSK:     psk,
		PadTo:   n.Padding(),
		Sign:    n.PrivKey.Sign,
		Verify: func(msg, sig []byte) bool {
			ok, err := public.Verify(msg, sig)
			return ok && err == nil
		},
	}, nil
}

// sharedKey returns the pre-shared key for a peer, or nil if none is set.
func (n *Node) sharedKey(peerID string) ([]byte, error) {
	var key []byte
	err := n.DB.QueryRow("SELECT psk FROM contact_keys WHERE peer_id = ?", peerID).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return key, err
}

// HasSharedKey reports whether messages with a contact use a pre-shared key.
func (n *Node) HasSharedKey(identifier string) (bool, error) {
	c, err := n.FindContact(identifier)
	if err != nil {
		return false, err
	}
	key, err := n.sharedKey(c.PeerID)
	return key != nil, err
}

// NewSharedKey creates and stores a key, returned as text to hand to the contact in person.
func (n *Node) NewSharedKey(identifier string) (string, error) {
	if n.readOnly() {
		return "", ErrReadOnly
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	code := base64.RawURLEncoding.EncodeToString(key)
	return code, n.SetSharedKey(identifier, code)
}

// SetSharedKey stores the key received from a contact. An empty code removes it.
func (n *Node) SetSharedKey(identifier, code string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	if c.PeerID == "" {
		return errors.New("contact has no Gramium peer ID")
	}
	if code == "" {
		_, err = n.DB.Exec("DELETE FROM contact_keys WHERE peer_id = ?", c.PeerID)
	} else {
		key, decodeErr := base64.RawURLEncoding.DecodeString(code)
		if decodeErr != nil || len(key) != 32 {
			return errors.New("invalid key: expected the 43-character code")
		}
		_, err = n.DB.Exec("INSERT OR REPLACE INTO contact_keys (peer_id, psk) VALUES (?, ?)", c.PeerID, key)
	}
	if err != nil {
		return err
	}
	return n.save()
}

type envelope struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	TTL  int64  `json:"ttl,omitempty"` // seconds until both sides delete it
	Time int64  `json:"time,omitempty"`
	// Move carries a signed identity move record (see rotate.go); Text is empty then.
	Move json.RawMessage `json:"move,omitempty"`
}

func (e envelope) check() error {
	if len(e.Move) > 0 {
		if len(e.Move) > identity.MaxSize || e.Text != "" || len(e.ID) > 64 {
			return errors.New("invalid move")
		}
		return nil
	}
	if e.Text == "" || len(e.Text) > MaxMessageSize || len(e.ID) > 64 || e.TTL < 0 || e.TTL > int64(safe.MaxTTL/time.Second) {
		return errors.New("invalid message")
	}
	return nil
}

// envelopeFor builds the wire form of a queued message.
func (n *Node) envelopeFor(messageID int64, msgID, text string, sent time.Time) (envelope, error) {
	env := envelope{ID: msgID, Text: text, Time: sent.Unix()}
	var err error
	if env.TTL, err = n.lifetime(messageID); err != nil {
		return env, err
	}
	return env, nil
}

// extended reports whether the receiver must understand more than plain text.
func (e envelope) extended() bool { return e.TTL > 0 || len(e.Move) > 0 }

// SendResult describes a stored outgoing message. Reason explains why it is still queued.
type SendResult struct {
	Message Message
	Reason  error
}

func writeFrame(w io.Writer, data []byte) error {
	if len(data) > maxFrameSize {
		return fmt.Errorf("frame too large: %d bytes", len(data))
	}
	buf := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(data)), uint32(len(data)))
	_, err := w.Write(append(buf, data...))
	return err
}

func readFrame(r io.Reader, max uint32) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(head[:])
	if length > max {
		return nil, fmt.Errorf("frame too large: %d bytes", length)
	}
	data := make([]byte, length)
	_, err := io.ReadFull(r, data)
	return data, err
}

func writeMeta(w io.Writer, meta PeerMeta) error {
	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

// readMeta reads byte by byte so that nothing after the newline is consumed.
func readMeta(r io.Reader) (*PeerMeta, error) {
	var buf bytes.Buffer
	var b [1]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, err
		}
		if b[0] == '\n' {
			break
		}
		if buf.Len() >= maxHandshakeSize {
			return nil, errors.New("metadata too long")
		}
		buf.WriteByte(b[0])
	}
	var meta PeerMeta
	if err := json.Unmarshal(buf.Bytes(), &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// SendMessage stores the message, then tries to deliver it. An undelivered message
// stays queued and is retried; that is reported in SendResult, not as an error.
func (n *Node) SendMessage(to string, data []byte, proto string) (SendResult, error) {
	if n.readOnly() {
		return SendResult{}, ErrReadOnly
	}
	//TOX DISABLED!!!
	//
	//if protocol == "tox" {
	//    if n.ToxNode == nil {
	//        return fmt.Errorf("Tox is not available")
	//    }
	//    return n.ToxNode.SendMessage(to, string(data), n.MyMeta)
	//}
	//
	//TOX DISABLED!!!
	var res SendResult
	msg, err := n.queue(to, data, proto)
	if err != nil {
		return res, err
	}
	res.Reason = n.flush(msg.ContactID, false)
	if err := n.DB.QueryRow("SELECT state FROM messages WHERE id = ?", msg.ID).Scan(&msg.State); err != nil {
		return res, err
	}
	res.Message = msg
	return res, nil
}

// QueueMessage stores a message and delivers it in the background, reporting through events.
func (n *Node) QueueMessage(to, text string) error {
	msg, err := n.queue(to, []byte(text), "gramium")
	if err != nil {
		return err
	}
	if n.begin() {
		go func() {
			defer n.wg.Done()
			n.flush(msg.ContactID, true) // the outbox retries on failure
		}()
	}
	return nil
}

// publish hands a draft row to the outbox.
func (n *Node) publish(msg *Message) error {
	msg.State = StatePending
	_, err := n.DB.Exec("UPDATE messages SET state = ? WHERE id = ?", msg.State, msg.ID)
	return err
}

func (n *Node) queue(to string, data []byte, proto string) (Message, error) {
	var msg Message
	if proto != "gramium" {
		return msg, fmt.Errorf("unsupported protocol %q", proto)
	}
	if len(data) == 0 || len(data) > MaxMessageSize || !utf8.Valid(data) {
		return msg, fmt.Errorf("message must be 1-%d bytes of UTF-8", MaxMessageSize)
	}
	c, err := n.FindContact(to)
	if errors.Is(err, ErrContactNotFound) {
		pid, decodeErr := peer.Decode(trimGramiumPrefix(to))
		if decodeErr != nil {
			return msg, err
		}
		c, err = n.ensureContact(pid.String(), false)
	}
	if err != nil {
		return msg, err
	}
	if c.Blocked {
		return msg, errors.New("contact is blocked")
	}
	if c.PeerID == "" {
		return msg, errors.New("contact has no Gramium peer ID")
	}
	if n.IsSelf(c.PeerID) {
		return n.saveNote(c, data)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return msg, err
	}
	msg, err = n.insertMessage(c.ID, true, string(data), hex.EncodeToString(id), stateDraft)
	if err != nil {
		return msg, err
	}
	ttl, err := n.timer(c.ID)
	if err != nil {
		return msg, err
	}
	if ttl > 0 {
		if err := n.expireAfter(msg.ID, ttl); err != nil {
			return msg, err
		}
	}
	if err := n.publish(&msg); err != nil {
		return msg, err
	}
	if err := n.save(); err != nil {
		return msg, fmt.Errorf("failed to save message: %w", err)
	}
	return msg, nil
}

// flush delivers queued messages to one contact in order, stopping at the first failure.
func (n *Node) flush(contactID int64, background bool) error {
	lock, _ := n.sendLocks.LoadOrStore(contactID, &sync.Mutex{})
	mu := lock.(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()

	for n.ctx.Err() == nil {
		msg := Message{ContactID: contactID, Outgoing: true}
		var msgID string
		var ts int64
		err := n.DB.QueryRow(`SELECT id, message, timestamp, COALESCE(msg_id,'') FROM messages
            WHERE contact_id = ? AND is_outgoing = 1 AND state = ? ORDER BY id LIMIT 1`,
			contactID, StatePending).Scan(&msg.ID, &msg.Text, &ts, &msgID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		msg.Time = time.Unix(ts, 0)
		c, err := n.contactWhere("id = ?", contactID)
		if err != nil {
			return err
		}
		if c.Blocked {
			return errors.New("contact is blocked")
		}

		if time.Since(msg.Time) > outboxTTL {
			msg.State = StateFailed
		} else {
			env, err := n.envelopeFor(msg.ID, msgID, msg.Text, msg.Time)
			if err != nil {
				return err
			}
			if msg.State, err = n.deliver(c, env); err != nil {
				// The peer is not reachable: leave the message in its mailbox if it has one.
				if n.ctx.Err() != nil || n.deposit(c, env) != nil {
					return err
				}
				msg.State = StateMailbox
			}
		}
		if _, err := n.DB.Exec("UPDATE messages SET state = ? WHERE id = ?", msg.State, msg.ID); err != nil {
			return err
		}
		if err := n.save(); err != nil {
			return err
		}
		if background {
			kind := EventDelivered
			if msg.State == StateFailed {
				kind = EventFailed
			}
			n.emit(Event{Kind: kind, Contact: c, Message: msg})
		}
	}
	return n.ctx.Err()
}

func (n *Node) deliver(c Contact, env envelope) (MessageState, error) {
	ctx, cancel := context.WithTimeout(n.ctx, DeliveryTimeout)
	defer cancel()

	pid, err := peer.Decode(c.PeerID)
	if err != nil {
		return StatePending, err
	}
	h, kad, mode := n.network()
	anonymity := mode == ModeAnonymity
	if anonymity {
		delay, err := rand.Int(rand.Reader, big.NewInt(4500))
		if err != nil {
			return StatePending, err
		}
		select {
		case <-time.After(time.Duration(delay.Int64()+500) * time.Millisecond):
		case <-ctx.Done():
			return StatePending, ctx.Err()
		}
	}
	n.resolve(ctx, h, kad, c, pid) // on failure NewStream may still know an address
	// Relayed connections are "limited" and must be allowed explicitly.
	stream, err := n.openStream(ctx, h, pid, c)
	if err != nil {
		return StatePending, fmt.Errorf("peer unreachable: %w", err)
	}
	// NewStream waits for identify, so the peer's protocol list is known here.
	if env.extended() && !speaks(h, pid, extProtocol) {
		stream.Reset()
		return StatePending, errors.New("peer needs a newer Gramium for disappearing messages")
	}
	ok := false
	defer func() {
		if ok {
			stream.Close()
		} else {
			stream.Reset()
		}
	}()
	if err := stream.SetDeadline(time.Now().Add(StreamTimeout)); err != nil {
		return StatePending, err
	}
	layer, err := n.layerConfig(protocolID, n.PeerID, pid, pid)
	if err != nil {
		return StatePending, err
	}
	secure, err := pq.Client(stream, layer)
	if err != nil {
		return StatePending, err
	}
	if err := writeMeta(secure, n.myMetaCopy()); err != nil {
		return StatePending, err
	}
	remote, err := readMeta(secure)
	if err != nil {
		return StatePending, err
	}
	// Minimal replies from peers that do not know us carry no name; keep what we have.
	if remote.Username != "" {
		if err := n.updateContactMeta(c.ID, remote); err != nil {
			return StatePending, err
		}
	}

	payload, err := json.Marshal(env)
	if err != nil {
		return StatePending, err
	}
	if err := writeFrame(secure, payload); err != nil {
		return StatePending, err
	}
	var ack [1]byte
	if _, err := io.ReadFull(secure, ack[:]); err != nil || ack[0] != ackByte {
		return StatePending, errors.New("peer did not acknowledge the message")
	}
	ok = true
	return StateDelivered, nil
}

func (n *Node) outboxLoop() {
	defer n.wg.Done()
	ticker := time.NewTicker(outboxInterval)
	defer ticker.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
		}
		rows, err := n.DB.Query("SELECT DISTINCT contact_id FROM messages WHERE is_outgoing = 1 AND state = ?", StatePending)
		if err != nil {
			continue
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
		// One goroutine per contact so an offline peer does not delay the others.
		var round sync.WaitGroup
		slots := make(chan struct{}, 8)
		for _, id := range ids {
			slots <- struct{}{}
			round.Add(1)
			go func(id int64) {
				defer round.Done()
				defer func() { <-slots }()
				n.flush(id, true) // unreachable peers are retried next round
			}(id)
		}
		round.Wait()
		n.flushMoves()
	}
}

func (n *Node) acquireStream(pid peer.ID) bool {
	n.streamMu.Lock()
	defer n.streamMu.Unlock()
	if n.streams[pid] >= MaxStreamsPerPeer {
		return false
	}
	n.streams[pid]++
	return true
}

func (n *Node) releaseStream(pid peer.ID) {
	n.streamMu.Lock()
	defer n.streamMu.Unlock()
	if n.streams[pid]--; n.streams[pid] <= 0 {
		delete(n.streams, pid)
	}
}

func (n *Node) handleStream(stream network.Stream) {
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

	if err := n.receive(stream, pid); err != nil {
		stream.Reset()
		n.emit(Event{Kind: EventWarning, Text: "incoming message rejected: " + safe.Text(err.Error(), 200)})
		return
	}
	stream.Close()
}

func (n *Node) receive(stream network.Stream, pid peer.ID) error {
	c, err := n.contactWhere("peer_id = ?", pid.String())
	if err != nil && !errors.Is(err, ErrContactNotFound) {
		return err
	}
	if c.Blocked {
		stream.Reset()
		return nil
	}
	now := time.Now()
	if !n.peerLimit.Allow(pid.String(), now) || !n.totalLimit.Allow("all", now) {
		return errors.New("rate limit exceeded")
	}
	if err := stream.SetDeadline(now.Add(StreamTimeout)); err != nil {
		return err
	}
	layer, err := n.layerConfig(protocolID, pid, n.PeerID, pid)
	if err != nil {
		return err
	}
	secure, err := pq.Server(stream, layer)
	if err != nil {
		return err
	}
	remote, err := readMeta(secure)
	if err != nil {
		return err
	}
	reply := n.myMetaCopy()
	// Do not hand the profile to strangers.
	if c.Name == "" {
		reply = PeerMeta{ClientName: reply.ClientName, ClientVersion: reply.ClientVersion}
	}
	if err := writeMeta(secure, reply); err != nil {
		return err
	}

	frame, err := readFrame(secure, maxFrameSize)
	if err != nil {
		return err
	}
	env := envelope{}
	if err := json.Unmarshal(frame, &env); err != nil {
		return err
	}
	if err := env.check(); err != nil {
		return err
	}
	if err := n.store(pid, remote, env); err != nil {
		return err
	}
	// ACK only after the message is encrypted on disk.
	if _, err := secure.Write([]byte{ackByte}); err != nil {
		return err
	}
	return nil
}

// store saves a checked incoming message once. remote is nil for mail.
func (n *Node) store(pid peer.ID, remote *PeerMeta, env envelope) error {
	if len(env.Move) > 0 {
		return n.applyMove(pid, env.Move)
	}
	// Serialise storing, so a retried message cannot be inserted twice.
	n.receiveMu.Lock()
	defer n.receiveMu.Unlock()

	c, err := n.ensureContact(pid.String(), true)
	if err != nil {
		return err
	}
	if remote != nil {
		if err := n.updateContactMeta(c.ID, remote); err != nil {
			return err
		}
		if c, err = n.contactWhere("id = ?", c.ID); err != nil {
			return err
		}
	}
	duplicate := false
	if env.ID != "" {
		var count int
		if err := n.DB.QueryRow("SELECT COUNT(*) FROM messages WHERE contact_id = ? AND is_outgoing = 0 AND msg_id = ?",
			c.ID, env.ID).Scan(&count); err != nil {
			return err
		}
		duplicate = count > 0
	}
	var msg Message
	if !duplicate {
		if msg, err = n.insertMessage(c.ID, false, env.Text, env.ID, StateDelivered); err != nil {
			return err
		}
		if env.TTL > 0 {
			if err := n.expireAfter(msg.ID, time.Duration(env.TTL)*time.Second); err != nil {
				return err
			}
		}
	}
	if err := n.save(); err != nil {
		return err
	}
	if !duplicate {
		n.emit(Event{Kind: EventMessage, Contact: c, Message: msg})
	}
	return nil
}
