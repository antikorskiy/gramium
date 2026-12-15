package core

import (
	"strings"

	"github.com/libp2p/go-libp2p/core/peer"

	"gramium/internal/link"
)

// IDForms returns the two written forms of a peer ID: as usual (52 characters) and
// packed (43 characters, the public key in base64url). Both are accepted as input.
func IDForms(id string) (plain, packed string, err error) {
	pid, err := peer.Decode(trimGramiumPrefix(id))
	if err != nil {
		return "", "", err
	}
	return pid.String(), link.PackID([]byte(pid)), nil
}

// trimGramiumPrefix turns any written form of a peer ID into the bare ID and
// leaves everything else, such as contact names, as it is.
func trimGramiumPrefix(id string) string {
	id = strings.TrimPrefix(id, "gramium:")
	if raw, err := link.UnpackID(id); err == nil {
		if pid, err := peer.IDFromBytes(raw); err == nil {
			return pid.String()
		}
	}
	return id
}
