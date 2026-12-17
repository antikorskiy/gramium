package safe

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// SafetyNumber is the same on both sides of a conversation: 12 groups of 5 digits
// derived from the two peer IDs. Two people compare it to rule out a wrong ID.
func SafetyNumber(idA, idB string) string {
	if idB < idA {
		idA, idB = idB, idA
	}
	sum := sha512.Sum512([]byte("gramium safety number v1\x00" + idA + "\x00" + idB))
	groups := make([]string, 12)
	for i := range groups {
		var v [8]byte
		copy(v[3:], sum[5*i:5*i+5])
		groups[i] = fmt.Sprintf("%05d", binary.BigEndian.Uint64(v[:])%100000)
	}
	return strings.Join(groups, " ")
}

const (
	MinTTL = 10 * time.Second
	MaxTTL = 30 * 24 * time.Hour
)

// ParseTTL reads "off", "30s", "5m", "2h", "7d" or "1w".
func ParseTTL(s string) (time.Duration, error) {
	if s == "off" {
		return 0, nil
	}
	units := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}
	bad := errors.New("time is off, or 10s..30d such as 30s, 5m, 2h, 7d")
	if len(s) < 2 || len(s) > 8 {
		return 0, bad
	}
	unit, ok := units[s[len(s)-1]]
	n, err := strconv.Atoi(s[:len(s)-1])
	if !ok || err != nil || n < 1 || n > int(MaxTTL/unit) {
		return 0, bad
	}
	if d := time.Duration(n) * unit; d >= MinTTL {
		return d, nil
	}
	return 0, bad
}

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Fingerprint is a short code, the same on both sides of a conversation (60 bits, as
// XXXX-XXXX-XXXX), derived from both peer IDs with SHA-512. If someone in the middle
// swaps a key, each side sees a different code, so reading it aloud or comparing it
// in another channel exposes the swap. Use SafetyNumber for the longer, stronger form.
func Fingerprint(idA, idB string) string {
	if idB < idA {
		idA, idB = idB, idA
	}
	sum := sha512.Sum512([]byte("gramium fingerprint v1\x00" + idA + "\x00" + idB))
	out := make([]byte, 0, 14)
	for i := range 12 {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, crockford[sum[i]&31])
	}
	return string(out)
}

// emojis are 64 single-code-point pictures that look different from one another.
var emojis = []string{
	"🐶", "🐱", "🐭", "🐹", "🐰", "🦊", "🐻", "🐼", "🐨", "🐯", "🦁", "🐮", "🐷", "🐸", "🐵", "🐔",
	"🐧", "🐦", "🦆", "🦉", "🐺", "🐗", "🐴", "🦄", "🐝", "🦋", "🐌", "🐞", "🐢", "🐍", "🐙", "🦀",
	"🐠", "🐬", "🐳", "🐘", "🌵", "🌲", "🌴", "🍀", "🍁", "🍄", "🌸", "🌻", "🌙", "⭐", "🔥", "💧",
	"🍎", "🍌", "🍇", "🍓", "🍒", "🍕", "🍔", "🍩", "🎈", "🎁", "🔑", "🚀", "⚽", "🎲", "🎸", "🔔",
}

// EmojiFingerprint is the same code as Fingerprint, but as 10 pictures (6 bits each, 60 bits),
// which are quicker to compare by eye. It uses different bytes of the hash, so it is an
// independent check, not a re-encoding.
func EmojiFingerprint(idA, idB string) string {
	if idB < idA {
		idA, idB = idB, idA
	}
	sum := sha512.Sum512([]byte("gramium fingerprint v1\x00" + idA + "\x00" + idB))
	var b strings.Builder
	for i := range 10 {
		b.WriteString(emojis[sum[16+i]&63])
	}
	return b.String()
}
