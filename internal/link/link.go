// Package link encodes peer IDs and group invitations as text: binary form in base64url.
// There is no compression: keys, hashes and tokens are random and do not compress.
package link

import (
	"encoding/base64"
	"errors"
	"strings"
)

const (
	InvitePrefix = "gramium:group/"

	// PackedLen is the length of a packed Ed25519 peer ID; a normal one is 52.
	PackedLen = 43

	maxData = 1024
	maxText = 2048
)

var errBad = errors.New("damaged or unsupported link")

func pack(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func unpack(text string) ([]byte, error) {
	if len(text) > maxText {
		return nil, errBad
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(text)
	if err != nil || len(data) > maxData {
		return nil, errBad
	}
	return data, nil
}

// An Ed25519 peer ID is these fixed bytes and the 32-byte public key.
const ed25519Head = "\x00\x24\x08\x01\x12\x20"

// shorten drops the fixed bytes. No other kind of peer ID is 32 bytes long.
func shorten(id []byte) []byte {
	if len(id) == len(ed25519Head)+32 && string(id[:len(ed25519Head)]) == ed25519Head {
		return id[len(ed25519Head):]
	}
	return id
}

func expand(id []byte) []byte {
	if len(id) == 32 {
		return append([]byte(ed25519Head), id...)
	}
	return id
}

// PackID returns the packed form of a binary peer ID.
func PackID(id []byte) string { return pack(shorten(id)) }

// UnpackID returns the binary peer ID of a short form: Z85 (40 characters) or base64url (43).
func UnpackID(s string) ([]byte, error) {
	if len(s) == ShortLen {
		id, err := z85Decode(s)
		if err != nil {
			return nil, err
		}
		return expand(id), nil
	}
	if len(s) != PackedLen {
		return nil, errBad
	}
	id, err := unpack(s)
	if err != nil {
		return nil, err
	}
	return expand(id), nil
}

// Invite lets its holder join a group through one member.
type Invite struct {
	Group [32]byte
	Token [32]byte
	Peer  []byte   // binary peer ID of the inviter
	Addrs [][]byte // binary multiaddresses without the peer ID; most useful first
}

const inviteVersion = 1

// Encode writes the invitation. With limit > 0, addresses that would make the text
// longer than that are left out.
func (in Invite) Encode(limit int) (string, error) {
	if len(in.Peer) == 0 || len(in.Peer) > 64 {
		return "", errBad
	}
	data := append([]byte{inviteVersion}, in.Group[:]...)
	data = append(data, in.Token[:]...)
	id := shorten(in.Peer)
	data = append(append(data, byte(len(id))), id...)
	text := InvitePrefix + pack(data)
	count := 0
	for _, a := range in.Addrs {
		if len(a) == 0 || len(a) > 255 || count == 8 {
			continue
		}
		longer := append(append(data[:len(data):len(data)], byte(len(a))), a...)
		if s := InvitePrefix + pack(longer); len(longer) <= maxData && (limit <= 0 || len(s) <= limit) {
			data, text = longer, s
			count++
		}
	}
	return text, nil
}

// DecodeInvite reads what Encode wrote.
func DecodeInvite(s string) (Invite, error) {
	var in Invite
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), InvitePrefix)
	if !ok {
		return in, errors.New("not a gramium group invitation")
	}
	data, err := unpack(rest)
	if err != nil || len(data) < 66 || data[0] != inviteVersion {
		return in, errBad
	}
	copy(in.Group[:], data[1:33])
	copy(in.Token[:], data[33:65])
	// field reads one length-prefixed value.
	data = data[65:]
	field := func() []byte {
		if len(data) == 0 || data[0] == 0 || len(data) < 1+int(data[0]) {
			return nil
		}
		v := data[1 : 1+int(data[0])]
		data = data[1+len(v):]
		return v
	}
	if in.Peer = field(); in.Peer == nil || len(in.Peer) > 64 {
		return in, errBad
	}
	in.Peer = expand(in.Peer)
	for len(data) > 0 {
		a := field()
		if a == nil || len(in.Addrs) == 8 {
			return in, errBad
		}
		in.Addrs = append(in.Addrs, a)
	}
	return in, nil
}
