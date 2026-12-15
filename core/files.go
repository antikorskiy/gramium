package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"gramium/internal/filexfer"
	"gramium/internal/pq"
	"gramium/internal/safe"
)

const (
	fileProtocol = protocol.ID("/gramium/file/1.0.0")
	fileIdle     = 2 * time.Minute
)

// FilesDir is where received files are stored, unencrypted.
func (n *Node) FilesDir() string { return filepath.Join(filepath.Dir(n.Cfg.DBPath), "files") }

// SendFile starts a transfer to an online contact; the outcome arrives as an event.
// It needs a direct connection: public relays are too limited for files.
func (n *Node) SendFile(identifier, path string) error {
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	if c.Blocked || c.PeerID == "" {
		return errors.New("cannot send files to this contact")
	}
	pid, err := peer.Decode(c.PeerID)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || info.Size() > filexfer.MaxFileSize) {
		err = fmt.Errorf("only regular files up to %d MiB can be sent", filexfer.MaxFileSize>>20)
	}
	if err != nil {
		f.Close()
		return err
	}
	if !n.begin() {
		f.Close()
		return errors.New("node is stopped")
	}
	go func() {
		defer n.wg.Done()
		defer f.Close()
		name := filexfer.SafeName(filepath.Base(path))
		if err := n.transfer(c, pid, name, info.Size(), f); err != nil {
			n.emit(Event{Kind: EventNotice, Contact: c, Text: "[ERROR] File " + name + " was not sent: " + safe.Text(err.Error(), 200)})
			return
		}
		if _, err := n.insertMessage(c.ID, true, fmt.Sprintf("[file] %s (%d bytes)", name, info.Size()), "", StateDelivered); err == nil {
			err = n.save()
			if err != nil {
				n.emit(Event{Kind: EventWarning, Text: "failed to save history: " + err.Error()})
			}
		}
		n.emit(Event{Kind: EventNotice, Contact: c, Text: "[OK] File " + name + " sent to " + c.Label()})
	}()
	return nil
}

func (n *Node) transfer(c Contact, pid peer.ID, name string, size int64, f *os.File) error {
	ctx, cancel := context.WithTimeout(n.ctx, DeliveryTimeout)
	defer cancel()
	h, kad, _ := n.network()
	n.resolve(ctx, h, kad, c, pid)
	stream, err := h.NewStream(ctx, pid, fileProtocol)
	if err != nil {
		return fmt.Errorf("no direct connection to the peer: %w", err)
	}
	ok := false
	defer func() {
		if ok {
			stream.Close()
		} else {
			stream.Reset()
		}
	}()
	extend := func() { stream.SetDeadline(time.Now().Add(fileIdle)) }
	extend()
	layer, err := n.layerConfig(fileProtocol, n.PeerID, pid, pid)
	if err != nil {
		return err
	}
	secure, err := pq.Client(stream, layer)
	if err != nil {
		return err
	}
	if err := filexfer.Send(secure, name, size, f, extend); err != nil {
		return err
	}
	ok = true
	return nil
}

// handleFile accepts files from saved contacts only.
func (n *Node) handleFile(stream network.Stream) {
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
	if err := n.receiveFile(stream, pid); err != nil {
		stream.Reset()
		n.emit(Event{Kind: EventWarning, Text: "incoming file rejected: " + safe.Text(err.Error(), 200)})
		return
	}
	stream.Close()
}

func (n *Node) receiveFile(stream network.Stream, pid peer.ID) error {
	c, err := n.contactWhere("peer_id = ?", pid.String())
	if err != nil || c.Name == "" || c.Blocked {
		return errors.New("files are accepted from saved contacts only")
	}
	if !n.peerLimit.Allow(pid.String(), time.Now()) {
		return errors.New("rate limit exceeded")
	}
	extend := func() { stream.SetDeadline(time.Now().Add(fileIdle)) }
	extend()
	layer, err := n.layerConfig(fileProtocol, pid, n.PeerID, pid)
	if err != nil {
		return err
	}
	secure, err := pq.Server(stream, layer)
	if err != nil {
		return err
	}
	path, size, err := filexfer.Receive(secure, n.FilesDir(), extend)
	if err != nil {
		return err
	}
	msg, err := n.insertMessage(c.ID, false, fmt.Sprintf("[file] %s (%d bytes)", path, size), "", StateDelivered)
	if err != nil {
		return err
	}
	if err := n.save(); err != nil {
		return err
	}
	n.emit(Event{Kind: EventMessage, Contact: c, Message: msg})
	return nil
}
