package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"

	"gramium/internal/filexfer"
	"gramium/internal/grouplog"
	"gramium/internal/pq"
	"gramium/internal/safe"
	"gramium/internal/vault"
)

const (
	fileProtocol = protocol.ID("/gramium/file/1.0.0")
	fileIdle     = 2 * time.Minute
)

// FilesDir is where received files are stored, unencrypted.
func (n *Node) FilesDir() string { return filepath.Join(filepath.Dir(n.Cfg.DBPath), "files") }

// SendFile starts a transfer to an online contact, or to every member of a group;
// the outcome arrives as events. It needs a direct connection: public relays are too
// limited for files.
func (n *Node) SendFile(identifier, path string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > filexfer.MaxFileSize {
		return fmt.Errorf("only regular files up to %d MiB can be sent", filexfer.MaxFileSize>>20)
	}
	var targets []Contact
	if strings.HasPrefix(identifier, "#") {
		if targets, err = n.groupContacts(identifier); err != nil {
			return err
		}
	} else {
		c, err := n.FindContact(identifier)
		if err != nil {
			return err
		}
		targets = []Contact{c}
	}
	for _, c := range targets {
		if c.Blocked || c.PeerID == "" {
			return errors.New("cannot send files to " + c.Label())
		}
		if err := n.startSend(c, path); err != nil {
			return err
		}
	}
	return nil
}

// groupContacts returns the other members of a group as contacts.
func (n *Node) groupContacts(ref string) ([]Contact, error) {
	g, err := n.FindGroup(ref)
	if err != nil {
		return nil, err
	}
	var out []Contact
	for _, m := range g.Members {
		if m.PeerID == n.PeerID.String() {
			continue
		}
		c, err := n.ensureContact(m.PeerID, false)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (n *Node) startSend(c Contact, path string) error {
	pid, err := peer.Decode(c.PeerID)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	info, err := f.Stat()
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
			n.emit(Event{Kind: EventNotice, Contact: c, Text: "[ERROR] File " + name + " was not sent to " + c.Label() + ": " + safe.Text(err.Error(), 200)})
			return
		}
		if _, err := n.insertMessage(c.ID, true, fmt.Sprintf("[file] %s (%d bytes)", name, info.Size()), "", StateDelivered); err == nil {
			if err := n.save(); err != nil {
				n.emit(Event{Kind: EventWarning, Text: "failed to save history: " + err.Error()})
			}
		}
		n.emit(Event{Kind: EventNotice, Contact: c, Text: "[OK] File " + name + " sent to " + c.Label()})
	}()
	return nil
}

const encSuffix = ".gfe"

// fileKey encrypts received files. It lives in the encrypted database.
func (n *Node) fileKey() ([]byte, error) {
	if v := n.setting("file_key"); v != "" {
		return base64.StdEncoding.DecodeString(v)
	}
	key := make([]byte, vault.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, n.setSetting("file_key", base64.StdEncoding.EncodeToString(key))
}

// ReceivedFiles lists the files received, by the names they had when sent.
func (n *Node) ReceivedFiles() []string {
	entries, _ := os.ReadDir(n.FilesDir())
	var out []string
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), encSuffix); ok && e.Type().IsRegular() {
			out = append(out, name)
		}
	}
	return out
}

// OpenFile decrypts a received file into files/opened and returns the path.
// The copy is not encrypted; /purge removes it.
func (n *Node) OpenFile(name string) (string, error) {
	name = filepath.Base(name)
	src, err := os.Open(filepath.Join(n.FilesDir(), name+encSuffix))
	if err != nil {
		return "", errors.New("no such received file; see /files")
	}
	defer src.Close()
	key, err := n.fileKey()
	if err != nil {
		return "", err
	}
	r, err := vault.NewReader(src, key)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(n.FilesDir(), "opened")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	out, err := os.CreateTemp(dir, "*-"+filexfer.SafeName(name))
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, r)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(out.Name())
		return "", err
	}
	return out.Name(), nil
}

// sharesGroup reports whether a peer is in a group with us.
func (n *Node) sharesGroup(pid peer.ID) bool {
	key, err := peerKey(pid)
	if err != nil {
		return false
	}
	n.groupMu.Lock()
	defer n.groupMu.Unlock()
	logs, err := n.visible()
	if err != nil {
		return false
	}
	return slices.ContainsFunc(logs, func(l *grouplog.Log) bool { return l.State().Role(key) != grouplog.None })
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
	if c.Blocked || (err != nil || c.Name == "") && !n.sharesGroup(pid) {
		return errors.New("files are accepted from saved contacts and group members only")
	}
	if err != nil {
		if c, err = n.ensureContact(pid.String(), true); err != nil {
			return err
		}
	}
	key, err := n.fileKey()
	if err != nil {
		return err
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
	path, size, err := filexfer.ReceiveWith(secure, n.FilesDir(), extend, filexfer.Options{
		Suffix: encSuffix,
		Wrap:   func(w io.Writer) (io.WriteCloser, error) { return vault.NewWriter(w, key) },
	})
	if err != nil {
		return err
	}
	name := strings.TrimSuffix(filepath.Base(path), encSuffix)
	msg, err := n.insertMessage(c.ID, false, fmt.Sprintf("[file] %s (%d bytes, encrypted; /files open %s)", name, size, name), "", StateDelivered)
	if err != nil {
		return err
	}
	if err := n.save(); err != nil {
		return err
	}
	n.emit(Event{Kind: EventMessage, Contact: c, Message: msg})
	return nil
}
