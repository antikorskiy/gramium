package core

import (
	"strings"

	"github.com/libp2p/go-libp2p/core/peer"

	"gramium/internal/link"
)

// IDForms returns the two written forms of a peer ID: as usual (52 characters) and
// short (40 characters, the public key in Z85). Both are accepted as input, and so is the older base64url form (43 characters).
func IDForms(id string) (plain, packed string, err error) {
	pid, err := peer.Decode(trimGramiumPrefix(id))
	if err != nil {
		return "", "", err
	}
	return pid.String(), link.ShortID([]byte(pid)), nil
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
