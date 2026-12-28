package grouplog

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// Replication: the caller says which group and what it has; the other side sends what
// is missing and says what it has; the caller sends what is missing there.
// The stream must already be encrypted and authenticated.
const (
	OpSync = "sync"
	OpJoin = "join"

	// HaveLimit is how many recent event IDs describe a replica.
	HaveLimit = 500

	maxFrame  = 64 << 10
	batchSize = 24 << 10
)

// Request opens a session.
type Request struct {
	Op    string `json:"op"`
	Group string `json:"group"`
	Token []byte `json:"token,omitempty"` // invitation, for join
	// Key and Sig are the pseudonym a new channel subscriber uses instead of its identity,
	// and its signature over JoinMessage. Ignored for groups.
	Key  []byte   `json:"key,omitempty"`
	Sig  []byte   `json:"sig,omitempty"`
	Have []string `json:"have,omitempty"`
	// Buckets summarises the caller's events; see Log.Buckets.
	Buckets []byte `json:"buckets,omitempty"`
}

type batch struct {
	Events  []Event  `json:"events,omitempty"`
	More    bool     `json:"more,omitempty"`
	Have    []string `json:"have,omitempty"`
	Buckets []byte   `json:"buckets,omitempty"`
	Closed  bool     `json:"closed,omitempty"` // nothing is accepted from the caller
	Error   string   `json:"error,omitempty"`
}

func write(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > maxFrame {
		return errors.New("frame too large")
	}
	_, err = w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...))
	return err
}

func read(r io.Reader, v any) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > maxFrame {
		return errors.New("frame too large")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// send writes events in batches; last carries the closing fields.
func send(w io.Writer, events []Event, last batch, tick func()) error {
	for len(events) > 0 {
		n, size := 0, 0
		for n < len(events) && (n == 0 || size+len(events[n].Body) <= batchSize) {
			size += len(events[n].Body) + 256
			n++
		}
		tick()
		if err := write(w, batch{Events: events[:n], More: true}); err != nil {
			return err
		}
		events = events[n:]
	}
	tick()
	return write(w, last)
}

// receive passes each batch to add and returns the closing one.
func receive(r io.Reader, add func([]Event) error, tick func()) (batch, error) {
	total := 0
	for {
		tick()
		var b batch
		if err := read(r, &b); err != nil {
			return b, err
		}
		if b.Error != "" {
			return b, errors.New("peer refused: " + printable(b.Error))
		}
		if total += len(b.Events); total > maxEvents {
			return b, errors.New("too many events")
		}
		if len(b.Events) > 0 {
			if err := add(b.Events); err != nil {
				return b, err
			}
		}
		if !b.More {
			return b, nil
		}
		if len(b.Events) == 0 {
			return b, errors.New("empty batch")
		}
	}
}

func printable(s string) string {
	out := []byte(s[:min(len(s), 120)])
	for i, c := range out {
		if c < ' ' || c > '~' {
			out[i] = '?'
		}
	}
	return string(out)
}

// Replica is one side's copy. The methods must be safe to call during a session.
type Replica interface {
	Recent() []string
	Buckets() []byte
	Missing(have []string, buckets []byte) []Event
	Add(events []Event) error
}

// Call runs a session as the caller. tick is called before each frame, to extend deadlines.
func Call(rw io.ReadWriter, req Request, r Replica, tick func()) error {
	req.Have, req.Buckets = r.Recent(), r.Buckets()
	tick()
	if err := write(rw, req); err != nil {
		return err
	}
	last, err := receive(rw, r.Add, tick)
	if err != nil || last.Closed {
		return err
	}
	if err := send(rw, r.Missing(last.Have, last.Buckets), batch{}, tick); err != nil {
		return err
	}
	_, err = receive(rw, func([]Event) error { return errors.New("unexpected events") }, tick)
	return err
}

// ReadRequest reads the opening of a session.
func ReadRequest(r io.Reader) (Request, error) {
	var req Request
	err := read(r, &req)
	if err == nil && (len(req.Have) > HaveLimit || len(req.Group) > 64 || len(req.Token) > 64 || len(req.Buckets) != 0 && len(req.Buckets) != 256*36) {
		err = errors.New("malformed request")
	}
	return req, err
}

// Serve answers a caller that may read and write the group.
func Serve(rw io.ReadWriter, req Request, r Replica, tick func()) error {
	if err := send(rw, r.Missing(req.Have, req.Buckets), batch{Have: r.Recent(), Buckets: r.Buckets()}, tick); err != nil {
		return err
	}
	if _, err := receive(rw, r.Add, tick); err != nil {
		return err
	}
	tick()
	return write(rw, batch{})
}

// Close answers a caller that was removed: it gets the given events and nothing is taken.
func Close(rw io.ReadWriter, events []Event, tick func()) error {
	return send(rw, events, batch{Closed: true}, tick)
}

// Refuse ends a session with a reason.
func Refuse(w io.Writer, reason string) error { return write(w, batch{Error: reason}) }

// JoinMessage is what a channel subscriber signs with its pseudonym to prove it owns it.
func JoinMessage(group string, token []byte) []byte {
	return append([]byte("gramium channel join|"+group+"|"), token...)
}
