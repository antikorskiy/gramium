package tui

import (
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type fake struct {
	mu   sync.Mutex
	sent []string
}

func (f *fake) Contacts() ([]Contact, error) {
	return []Contact{{ID: "p1", Name: "alice"}, {ID: "p2", Name: "bad\x1b[2Jname", Unknown: true}}, nil
}
func (f *fake) History(string) ([]Message, error) {
	return []Message{{Text: "hi \x1b]0;evil\x07 there", Time: time.Unix(0, 0)}}, nil
}
func (f *fake) Status() []string { return []string{"speed", "0 peers"} }
func (f *fake) Send(id, text string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, id+":"+text)
	return nil
}
func (f *fake) Command(line string, c Console) (bool, error) {
	if line == "/who" {
		c.Print(Info, "current="+c.Current())
		return false, nil
	}
	if line == "/ask" {
		answer, err := c.Ask("Password:", true)
		c.Print(Good, "got "+answer)
		return false, err
	}
	return line == "/exit", nil
}

func press(a *App, input string) (quit bool) {
	keys, _ := parseKeys([]byte(input))
	for _, k := range keys {
		quit = a.handle(k) || quit
	}
	return quit
}

func wait(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timeout")
}

func TestParseKeys(t *testing.T) {
	keys, rest := parseKeys([]byte("a\x1b[A\r\x1b[5"))
	if len(keys) != 3 || keys[1].code != keyUp || keys[2].code != keyEnter || string(rest) != "\x1b[5" {
		t.Fatalf("%v %q", keys, rest)
	}
	cyr := []byte("я")
	keys, rest = parseKeys(cyr[:1])
	if len(keys) != 0 {
		t.Fatal(keys)
	}
	keys, _ = parseKeys(append(rest, cyr[1:]...))
	if len(keys) != 1 || keys[0].r != 'я' {
		t.Fatal(keys)
	}
}

func TestWrap(t *testing.T) {
	got := wrap("один два три", 8)
	if strings.Join(got, "|") != "один два|три" {
		t.Fatalf("%q", got)
	}
	if got := wrap("漢字漢字", 5); len(got) != 2 {
		t.Fatalf("%q", got)
	}
	if width(fit("漢字", 3)) != 3 {
		t.Fatal("fit")
	}
}

func TestSendAndSanitize(t *testing.T) {
	f := &fake{}
	a := New(f, true)
	a.load()
	press(a, "\t")
	a.load()
	press(a, "привет\r")
	wait(t, func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.sent) == 1 })
	if f.sent[0] != "p1:привет" {
		t.Fatal(f.sent)
	}
	a.load()
	frame := a.render(100, 24)
	if strings.Contains(frame, "\x1b[2J") || strings.Contains(frame, "\x1b]0;") {
		t.Fatalf("escape from peer reached the terminal: %q", frame)
	}
	for _, size := range [][2]int{{30, 8}, {40, 10}, {200, 60}, {5, 2}} {
		a.render(size[0], size[1])
	}
}

func TestSecretPrompt(t *testing.T) {
	a := New(&fake{}, false)
	press(a, "/ask\r")
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return len(a.prompts) == 1 })
	press(a, "s3cret")
	if frame := a.render(80, 20); strings.Contains(frame, "s3cret") || !strings.Contains(frame, "••••••") {
		t.Fatal("secret is visible")
	}
	press(a, "\r")
	wait(t, func() bool { return strings.Contains(a.render(80, 20), "got s3cret") })
}

func TestProxyPasswordNotRemembered(t *testing.T) {
	a := New(&fake{}, false)
	press(a, "/proxy socks5://u:p@h:1\r")
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.history) != 0 {
		t.Fatal(a.history)
	}
}

func TestPasteDoesNotSend(t *testing.T) {
	a := New(&fake{}, false)
	press(a, "\x1b[200~a\nb\x1b[201~")
	a.mu.Lock()
	defer a.mu.Unlock()
	if string(a.input) != "a b" {
		t.Fatalf("%q", string(a.input))
	}
}

func TestRunQuits(t *testing.T) {
	r, w := io.Pipe()
	done := make(chan error)
	go func() {
		done <- New(&fake{}, true).Run(r, io.Discard, func() (int, int, error) { return 80, 24, nil })
	}()
	w.Write([]byte("/exit\r"))
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("did not quit")
	}
}

func TestCommandKeepsChatAndShowsFullID(t *testing.T) {
	a := New(&fake{}, false)
	a.load()
	press(a, "\t")
	a.load()
	press(a, "/who\r")
	wait(t, func() bool { return strings.Contains(a.render(100, 30), "current=p1") })
	a.mu.Lock()
	current := a.current
	a.mu.Unlock()
	if current != "p1" {
		t.Fatalf("chat changed to %q", current)
	}
	press(a, "\t")
	a.load()
	if frame := a.render(100, 30); !strings.Contains(frame, "Full ID:") || !strings.Contains(frame, "p2") || strings.Contains(frame, "current=p1") {
		t.Fatalf("%q", frame)
	}
}
