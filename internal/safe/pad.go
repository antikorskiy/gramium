package safe

import (
	"crypto/rand"
	"encoding/binary"
)

const (
	padMarker = 0x5044
	padBlock  = 1024
)

// Pad hides the exact length of data by padding it to a multiple of 1024 bytes.
// Layout: marker(2) | length(2) | data | random. len(data) must be <= 65535.
func Pad(data []byte) ([]byte, error) {
	size := (len(data) + 4 + padBlock - 1) / padBlock * padBlock
	out := make([]byte, size)
	binary.BigEndian.PutUint16(out[:2], padMarker)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(data)))
	copy(out[4:], data)
	if _, err := rand.Read(out[4+len(data):]); err != nil {
		return nil, err
	}
	return out, nil
}

// Unpad reverses Pad. Data that is not padded is returned unchanged.
func Unpad(data []byte) []byte {
	if len(data) < padBlock || len(data)%padBlock != 0 || binary.BigEndian.Uint16(data[:2]) != padMarker {
		return data
	}
	n := int(binary.BigEndian.Uint16(data[2:4]))
	if n > len(data)-4 {
		return data
	}
	return data[4 : 4+n]
}
