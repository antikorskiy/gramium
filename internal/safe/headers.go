package safe

import (
	"errors"
	"fmt"
	"strings"
)

// Limits for user-defined headers. They apply both to creating and to reading,
// so a peer cannot make us store or print unbounded data.
const (
	MaxHeaders     = 20
	MaxHeaderName  = 32  // bytes
	MaxHeaderValue = 128 // bytes
)

// Header is a user-defined name and value shared with contacts.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CheckHeader reports why a header is not acceptable.
func CheckHeader(h Header) error {
	if h.Name == "" || len(h.Name) > MaxHeaderName {
		return fmt.Errorf("header name must be 1-%d characters", MaxHeaderName)
	}
	for _, r := range h.Name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return errors.New("header name may contain only A-Z, a-z, 0-9, - and _")
		}
	}
	if h.Value == "" || len(h.Value) > MaxHeaderValue || Text(h.Value, MaxHeaderValue) != h.Value {
		return fmt.Errorf("header value must be 1-%d bytes of printable text", MaxHeaderValue)
	}
	return nil
}

// ReadHeaders looks at the first MaxHeaders entries only and drops invalid or repeated ones.
func ReadHeaders(in []Header) []Header {
	if len(in) > MaxHeaders {
		in = in[:MaxHeaders]
	}
	var out []Header
	seen := make(map[string]bool)
	for _, h := range in {
		key := strings.ToLower(h.Name)
		if CheckHeader(h) == nil && !seen[key] {
			seen[key] = true
			out = append(out, h)
		}
	}
	return out
}

// SetHeader returns a new list with the header added or replaced. An empty value removes it.
func SetHeader(list []Header, name, value string) ([]Header, error) {
	var out []Header
	found := false
	for _, h := range list {
		if !strings.EqualFold(h.Name, name) {
			out = append(out, h)
			continue
		}
		found = true
		if value != "" {
			out = append(out, Header{name, value})
		}
	}
	if value == "" {
		if !found {
			return nil, errors.New("no such header")
		}
		return out, nil
	}
	if err := CheckHeader(Header{name, value}); err != nil {
		return nil, err
	}
	if !found {
		if len(out) >= MaxHeaders {
			return nil, fmt.Errorf("at most %d headers", MaxHeaders)
		}
		out = append(out, Header{name, value})
	}
	return out, nil
}
