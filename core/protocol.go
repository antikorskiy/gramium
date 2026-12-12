package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"

	"gramium/internal/safe"
)

// 1.0.0: meta line, meta reply, one frame with raw text.
// 1.1.0: same handshake, one frame with a JSON envelope, then an ACK byte after the receiver saved it.
const (
	protocolV1 protocol.ID = "/gramium/1.0.0"
	protocolV2 protocol.ID = "/gramium/1.1.0"

	MaxMessageSize    = 8192
	maxFrameSize      = 65536
	maxHandshakeSize  = 16384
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

type envelope struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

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
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return msg, err
	}
	msg, err = n.insertMessage(c.ID, true, string(data), hex.EncodeToString(id), StatePending)
	if err != nil {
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

		var deliverErr error
		if time.Since(msg.Time) > outboxTTL {
			msg.State = StateFailed
		} else if msg.State, deliverErr = n.deliver(c, envelope{ID: msgID, Text: msg.Text}); deliverErr != nil {
			return deliverErr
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
	if c.Addr != "" && !(n.Proxy() != "" && strings.HasPrefix(c.Addr, "/dns")) {
		if addr, err := ma.NewMultiaddr(c.Addr); err == nil {
			if info, err := peer.AddrInfoFromP2pAddr(addr); err == nil && info.ID == pid {
				h.Peerstore().AddAddrs(pid, info.Addrs, peerstore.TempAddrTTL)
			}
		}
	}
	if h.Network().Connectedness(pid) != network.Connected {
		lookup, stop := context.WithTimeout(ctx, 20*time.Second)
		if info, err := kad.FindPeer(lookup, pid); err == nil {
			h.Peerstore().AddAddrs(pid, info.Addrs, peerstore.TempAddrTTL)
		}
		stop()
	}
	// Relayed connections are "transient" and must be allowed explicitly.
	stream, err := h.NewStream(network.WithUseTransient(ctx, "gramium"), pid, protocolV2, protocolV1)
	if err != nil {
		return StatePending, fmt.Errorf("peer unreachable: %w", err)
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
	if err := writeMeta(stream, n.myMetaCopy()); err != nil {
		return StatePending, err
	}
	remote, err := readMeta(stream)
	if err != nil {
		return StatePending, err
	}
	v2 := stream.Protocol() == protocolV2
	// Minimal replies from peers that do not know us carry no name; keep what we have.
	if remote.Username != "" {
		if err := n.updateContactMeta(c.ID, remote); err != nil {
			return StatePending, err
		}
	}

	payload := []byte(env.Text)
	if v2 {
		if payload, err = json.Marshal(env); err != nil {
			return StatePending, err
		}
	}
	// 1.0.0 receivers only unpad a single 1024-byte block.
	if anonymity && (v2 || len(payload) <= 1020) {
		if payload, err = safe.Pad(payload); err != nil {
			return StatePending, err
		}
	}
	if err := writeFrame(stream, payload); err != nil {
		return StatePending, err
	}
	if !v2 {
		ok = true
		return StateSent, nil
	}
	var ack [1]byte
	if _, err := io.ReadFull(stream, ack[:]); err != nil || ack[0] != ackByte {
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
	remote, err := readMeta(stream)
	if err != nil {
		return err
	}
	v2 := stream.Protocol() == protocolV2
	reply := n.myMetaCopy()
	// Do not hand the profile to strangers.
	if c.Name == "" {
		reply = PeerMeta{ClientName: reply.ClientName, ClientVersion: reply.ClientVersion}
	}
	if err := writeMeta(stream, reply); err != nil {
		return err
	}

	max := uint32(MaxMessageSize)
	if v2 {
		max = maxFrameSize
	}
	frame, err := readFrame(stream, max)
	if err != nil {
		return err
	}
	env := envelope{}
	if v2 {
		if err := json.Unmarshal(safe.Unpad(frame), &env); err != nil {
			return err
		}
	} else {
		env.Text = strings.ToValidUTF8(string(safe.Unpad(frame)), "�")
	}
	if env.Text == "" || len(env.Text) > 3*MaxMessageSize || len(env.ID) > 64 || (v2 && len(env.Text) > MaxMessageSize) {
		return errors.New("invalid message")
	}

	// Serialise storing, so a retried message cannot be inserted twice.
	n.receiveMu.Lock()
	defer n.receiveMu.Unlock()

	c, err = n.ensureContact(pid.String(), true)
	if err != nil {
		return err
	}
	if err := n.updateContactMeta(c.ID, remote); err != nil {
		return err
	}
	if c, err = n.contactWhere("id = ?", c.ID); err != nil {
		return err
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
	}
	if err := n.save(); err != nil {
		return err
	}
	if !duplicate {
		n.emit(Event{Kind: EventMessage, Contact: c, Message: msg})
	}
	if v2 {
		// ACK only after the message is encrypted on disk.
		if _, err := stream.Write([]byte{ackByte}); err != nil {
			return err
		}
	}
	return nil
}
