package link

import "errors"

// Z85 (ZeroMQ RFC 32) writes 4 bytes as 5 characters: 32 bytes become 40 characters,
// against 43 in base64url. Only user IDs use it; group links stay base64url.
const z85Alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"

// ShortLen is the length of a user ID in Z85.
const ShortLen = 40

var z85Index = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(z85Alphabet); i++ {
		t[z85Alphabet[i]] = int8(i)
	}
	return
}()

func z85Encode(data []byte) (string, error) {
	if len(data)%4 != 0 {
		return "", errors.New("z85 needs a multiple of 4 bytes")
	}
	out := make([]byte, 0, len(data)/4*5)
	for i := 0; i < len(data); i += 4 {
		v := uint32(data[i])<<24 | uint32(data[i+1])<<16 | uint32(data[i+2])<<8 | uint32(data[i+3])
		var c [5]byte
		for j := 4; j >= 0; j-- {
			c[j] = z85Alphabet[v%85]
			v /= 85
		}
		out = append(out, c[:]...)
	}
	return string(out), nil
}

func z85Decode(s string) ([]byte, error) {
	if len(s)%5 != 0 {
		return nil, errBad
	}
	out := make([]byte, 0, len(s)/5*4)
	for i := 0; i < len(s); i += 5 {
		var v uint64
		for j := 0; j < 5; j++ {
			d := z85Index[s[i+j]]
			if d < 0 {
				return nil, errBad
			}
			v = v*85 + uint64(d)
		}
		if v > 0xFFFFFFFF { // not produced by the encoder
			return nil, errBad
		}
		out = append(out, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
	return out, nil
}

// ShortID returns the short form of a binary peer ID: 40 characters for Ed25519 keys.
// Other kinds of IDs (not a multiple of 4 bytes after shortening) fall back to base64url.
func ShortID(id []byte) string {
	short := shorten(id)
	if len(short) == 32 {
		if s, err := z85Encode(short); err == nil {
			return s
		}
	}
	return pack(short)
}
