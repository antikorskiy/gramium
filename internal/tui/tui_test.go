package tui

import (
	"errors"
	"fmt"
	"io"
	"regexp"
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
func (f *fake) Profile() []Field {
	return []Field{{"Peer ID", "12D3KooWabc"}, {"Address", "/ip4/1.2.3.4/tcp/4001/p2p/" + strings.Repeat("Q", 120)}}
}
func (f *fake) Status() []string { return []string{"speed", "0 peers"} }
func (f *fake) Metrics() []Line {
	return []Line{{Info, "PEERS"}, {Plain, "evil\x1b[2J"}}
}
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
	press(a, "\t\t\t") // Console -> Metrics -> Profile -> first contact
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
	press(a, "\t\t\t") // Console -> Metrics -> Profile -> first contact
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

func TestMetricsView(t *testing.T) {
	a := New(&fake{}, false)
	a.load()
	press(a, "\t") // Console -> Metrics
	a.load()
	frame := a.render(80, 20)
	if !strings.Contains(frame, "Gramium › Metrics") || !strings.Contains(frame, "PEERS") || strings.Contains(frame, "evil\x1b[2J") {
		t.Fatalf("%q", frame)
	}
	press(a, "/who\r") // commands run in the console, with no current contact
	wait(t, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return !a.busy && a.current == ""
	})
	if !strings.Contains(a.render(80, 20), "current=") || strings.Contains(a.render(80, 20), "current=\x00") {
		t.Fatal("command output is missing")
	}
}

func TestQRLinesAreNotWrapped(t *testing.T) {
	a := New(&fake{}, true)
	a.Print(QR, "  "+strings.Repeat("█", 33)+"  ")
	if frame := a.render(80, 20); !strings.Contains(frame, "\x1b[30;107m  "+strings.Repeat("█", 33)+"  \x1b[0m") {
		t.Fatalf("%q", frame)
	}
	if frame := a.render(30, 20); strings.Contains(frame, "█") || !strings.Contains(frame, "Widen") {
		t.Fatalf("%q", frame)
	}
}

func TestHighlightAddsOnlyColours(t *testing.T) {
	escapes := regexp.MustCompile("\x1b\\[[0-9;]*m")
	for _, line := range []string{
		"NODE", "PEERS: 2 (1 in, 1 out)", "  Uptime:       3s", "    /add <name> <id>   add", "[OK] done",
		"  + /ip4/1.2.3.4/tcp/1", "  12D3Koo [in, gramium, dht]", "    ↓ 1 B ↑ 2 B", "просто текст on off",
	} {
		got := Highlight(line)
		if escapes.ReplaceAllString(got, "") != line {
			t.Errorf("text changed: %q -> %q", line, got)
		}
		if got == line {
			t.Errorf("not highlighted: %q", line)
		}
	}
}

func TestNoColourMeansNoColourCodes(t *testing.T) {
	a := New(&fake{}, false)
	a.load()
	press(a, "\t\t")
	a.load()
	if frame := a.render(100, 24); regexp.MustCompile("\x1b\\[(3|4|9)[0-9;]*m").MatchString(frame) {
		t.Fatalf("%q", frame)
	}
}

func TestArrowsScrollAndCtrlPRecallsInput(t *testing.T) {
	a := New(&fake{}, false)
	for i := range 40 {
		a.Print(Plain, fmt.Sprintf("line-%02d", i))
	}
	press(a, "/who\r")
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return !a.busy })
	bottom := a.render(80, 12)
	press(a, "\x1b[A\x1b[A\x1b[A")
	if a.scroll != 3 || len(a.input) != 0 || a.render(80, 12) == bottom {
		t.Fatal(a.scroll, string(a.input))
	}
	press(a, "\x1b[B\x1b[B\x1b[B\x1b[B")
	if a.scroll != 0 {
		t.Fatal(a.scroll)
	}
	press(a, "\x10")
	if string(a.input) != "/who" {
		t.Fatalf("%q", string(a.input))
	}
	press(a, "\x0e")
	if len(a.input) != 0 {
		t.Fatalf("%q", string(a.input))
	}
}

func TestCommandsNeverBecomeMessages(t *testing.T) {
	for _, secret := range []string{"/key bob set abc123", "/proxy socks5://u:p@h:1", "/group join gramium:group/x?invite=t"} {
		if got := echo(secret); strings.Contains(got, "abc123") || strings.Contains(got, "u:p") || strings.Contains(got, "invite") {
			t.Fatal(got)
		}
	}
	b := &fake{}
	a := New(b, false)
	a.current = "p1"
	a.busy, a.asking = true, true // /changepass is about to prompt
	a.input = []rune("my password")
	a.submit()
	if string(a.input) != "my password" {
		t.Fatal("sent while a command was going to ask")
	}
}

func TestTabCompletion(t *testing.T) {
	a := New(&fake{}, false)
	a.Commands = []string{"/send", "/sendfile", "/status"}
	a.contacts = []Contact{{ID: "p1", Name: "bob"}, {ID: "#g", Name: "team", Group: true}, {ID: "p2", Name: "bobby"}}
	a.input, a.cursor = []rune("/sta"), 4
	a.complete()
	if string(a.input) != "/status " {
		t.Fatal(string(a.input))
	}
	a.input, a.cursor = []rune("/send"), 5
	a.complete()
	if string(a.input) != "/send" { // two candidates, no common extension
		t.Fatal(string(a.input))
	}
	a.input, a.cursor = []rune("/send bo"), 8
	a.complete()
	if string(a.input) != "/send bob" {
		t.Fatal(string(a.input))
	}
	a.input, a.cursor = []rune("/send #te"), 9
	a.complete()
	if string(a.input) != "/send #team " {
		t.Fatal(string(a.input))
	}
}

func TestMouse(t *testing.T) {
	keys, _ := parseKeys([]byte("\x1b[<64;10;5M\x1b[<0;3;4M\x1b[<0;3;4m\x1b[<35;1000;999M"))
	if len(keys) != 4 || keys[0].btn != 64 || keys[1].x != 3 || keys[1].y != 4 || !keys[1].press || keys[2].press || keys[3].x != 1000 {
		t.Fatalf("%+v", keys)
	}
	if bad, _ := parseKeys([]byte("\x1b[<1;2M")); len(bad) != 0 {
		t.Fatal(bad)
	}
	a := New(&fake{}, false)
	a.contacts = []Contact{{ID: "p1", Name: "bob"}, {ID: "p2", Name: "carol"}}
	a.render(100, 30)
	// Rows: 2 console, 3 metrics, 4 profile, 5 bob, 6 carol.
	a.mouseEvent(key{code: keyMouse, btn: 0, x: 3, y: 6, press: true})
	if a.current != "p2" {
		t.Fatal(a.current)
	}
	a.mouseEvent(key{code: keyMouse, btn: 0, x: 3, y: 2, press: true})
	if a.current != "" {
		t.Fatal(a.current)
	}
	a.mouseEvent(key{code: keyMouse, btn: 64 | 4, x: 40, y: 10}) // wheel with shift
	if a.scroll != 3 {
		t.Fatal(a.scroll)
	}
	a.input, a.cursor = []rune("hello"), 5
	a.render(100, 30)
	a.mouseEvent(key{code: keyMouse, btn: 0, x: 2 + a.labelW + 1, y: 30, press: true})
	if a.cursor != 2 {
		t.Fatal(a.cursor)
	}
	a.input, a.cursor = []rune("one two"), 7
	a.handle(key{code: keyWordLeft})
	if a.cursor != 4 {
		t.Fatal(a.cursor)
	}
}

func TestKeyboardControl(t *testing.T) {
	a := New(&fake{}, false)
	a.contacts = []Contact{{ID: "p1", Name: "bob"}, {ID: "p2", Name: "carol"}}
	a.history = []string{"/status", "/list"}
	a.histPos = 2
	press(a, "\x1b[1;3A") // Alt+Up
	if string(a.input) != "/list" {
		t.Fatal(string(a.input))
	}
	press(a, "\x1b[A") // browsing continues
	if string(a.input) != "/status" {
		t.Fatal(string(a.input))
	}
	a.input, a.cursor, a.histPos = nil, 0, 2
	press(a, "\x1b4")
	if a.current != "p1" { // console, metrics, profile, bob
		t.Fatal(a.current)
	}
	a.unread["p2"] = 2
	press(a, "\x1bn")
	if a.current != "p2" {
		t.Fatal(a.current)
	}
	press(a, "one two three\v") // Ctrl+K at the end changes nothing
	a.cursor = 4
	press(a, "\x0b")
	if string(a.input) != "one " {
		t.Fatal(string(a.input))
	}
}

func TestReadLineEditing(t *testing.T) {
	var out strings.Builder
	// Cyrillic: Backspace removes one letter, not one byte.
	got, err := ReadLine(strings.NewReader("п\u0430роль\x7f\x7f\x7fX\r"), &out, "> ", true, 80)
	if err != nil || got != "парX" {
		t.Fatalf("%q %v", got, err)
	}
	got, err = ReadLine(strings.NewReader("abc\x1b[D\x1b[3~d\r"), &out, "> ", false, 80)
	if err != nil || got != "abd" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := ReadLine(strings.NewReader("ab\x03"), &out, "> ", false, 80); err != ErrCancelled {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "пар") {
		t.Fatal("secret printed")
	}
}

func TestProfileCopy(t *testing.T) {
	a := New(&fake{}, false)
	a.load()
	press(a, "\x1b3") // Profile
	a.load()
	out := a.render(80, 24)
	if !strings.Contains(out, "Peer ID") || !strings.Contains(out, "Address") {
		t.Fatal(out)
	}
	press(a, "\r") // copies selected field
	a.mu.Lock()
	got := a.toCopy
	a.mu.Unlock()
	if got != "12D3KooWabc" {
		t.Fatalf("%q", got)
	}
	a.mu.Lock()
	a.toCopy = ""
	a.mu.Unlock()
	press(a, "\x1b[B\r")
	a.mu.Lock()
	got = a.toCopy
	a.mu.Unlock()
	if !strings.HasPrefix(got, "/ip4/1.2.3.4") || len(got) < 120 {
		t.Fatalf("%q", got)
	}
	// A click on the first field copies it too.
	a.mu.Lock()
	a.toCopy = ""
	a.mu.Unlock()
	a.render(80, 24)
	a.mouseEvent(key{code: keyMouse, btn: 0, x: 40, y: a.profileStart[0] + 2, press: true})
	a.mu.Lock()
	got = a.toCopy
	a.mu.Unlock()
	if got != "12D3KooWabc" {
		t.Fatalf("click: %q", got)
	}
}

func TestWrapHard(t *testing.T) {
	for _, l := range wrapHard(strings.Repeat("漢a", 30), 7) {
		if width(l) > 7 {
			t.Fatal(l)
		}
	}
	if got := wrapHard("", 5); len(got) != 1 {
		t.Fatal(got)
	}
}

func TestPasteBracketed(t *testing.T) {
	a := New(&fake{}, false)
	press(a, "\x1b[200~one\ttwo\r\nthree\x1b[201~")
	if string(a.input) != "one two three" && string(a.input) != "one two  three" {
		t.Fatalf("%q", string(a.input))
	}
}

type lockFake struct {
	fake
	after   time.Duration
	allowed chan struct{}
}

func (l *lockFake) LockAfter() time.Duration { return l.after }
func (l *lockFake) Unlock(c Console) error {
	pw, err := c.Ask("Password: ", true)
	if err != nil {
		return err
	}
	if pw != "secret" {
		return errors.New("wrong password")
	}
	return nil
}

func TestPrivacyLock(t *testing.T) {
	f := &lockFake{after: time.Minute}
	a := New(f, false)
	a.load()
	a.checkLock()
	a.mu.Lock()
	if a.locked {
		t.Fatal("locked too early")
	}
	a.lastInput = time.Now().Add(-2 * time.Minute)
	a.mu.Unlock()
	a.checkLock()
	out := a.render(80, 24)
	if !strings.Contains(out, "locked") || strings.Contains(out, "bob") {
		t.Fatal(out)
	}
	press(a, "x") // starts the unlock prompt
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return len(a.prompts) == 1 })
	press(a, "bad\r")
	wait(t, func() bool { return strings.Contains(a.render(80, 24), "wrong password") })
	a.mu.Lock()
	if !a.locked {
		t.Fatal("unlocked by a wrong password")
	}
	a.mu.Unlock()
	press(a, "x")
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return len(a.prompts) == 1 })
	press(a, "secret\r")
	wait(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return !a.locked })
}

func TestFingerprintInTitle(t *testing.T) {
	a := New(&fake{}, false)
	a.contacts = []Contact{{ID: "p1", Name: "bob", Fingerprint: "ABCD-EFGH-JKMN", Verified: true}}
	a.current = "p1"
	out := a.render(100, 24)
	if !strings.Contains(out, "key ABCD-EFGH-JKMN ✓") {
		t.Fatal(out)
	}
}

func TestEmojiInTitle(t *testing.T) {
	a := New(&fake{}, false)
	a.contacts = []Contact{{ID: "p1", Name: "bob", Fingerprint: "ABCD-EFGH-JKMN", Emoji: "🐶🐱🦊🔑"}}
	a.current = "p1"
	if out := a.render(100, 24); !strings.Contains(out, "🐶🐱🦊🔑") {
		t.Fatal(out)
	}
	if width("🐶") != 2 {
		t.Fatal(width("🐶"))
	}
}

type draftFake struct {
	fake
	dmu    sync.Mutex
	stored map[string]string
	pinned map[string]bool
}

func (d *draftFake) Drafts() map[string]string {
	d.dmu.Lock()
	defer d.dmu.Unlock()
	out := map[string]string{}
	for k, v := range d.stored {
		out[k] = v
	}
	return out
}
func (d *draftFake) SetDraft(id, text string) {
	d.dmu.Lock()
	defer d.dmu.Unlock()
	if text == "" {
		delete(d.stored, id)
	} else {
		d.stored[id] = text
	}
}
func (d *draftFake) SetPinned(id string, on bool) error {
	d.dmu.Lock()
	defer d.dmu.Unlock()
	d.pinned[id] = on
	return nil
}

func TestDrafts(t *testing.T) {
	d := &draftFake{stored: map[string]string{"p2": "from last run"}, pinned: map[string]bool{}}
	a := New(d, false)
	a.load()
	press(a, "\t\t\t") // console -> metrics -> profile -> alice
	if a.current != "p1" {
		t.Fatal(a.current)
	}
	press(a, "unfinished")
	press(a, "\t") // next chat: bob's stored draft appears, alice's text is kept aside
	if a.current != "p2" || string(a.input) != "from last run" {
		t.Fatalf("%q %q", a.current, string(a.input))
	}
	if out := a.render(100, 24); !strings.Contains(out, "✎") {
		t.Fatal("no draft mark for the other chat")
	}
	a.flushDrafts()
	d.dmu.Lock()
	got := d.stored["p1"]
	d.dmu.Unlock()
	if got != "unfinished" {
		t.Fatalf("not stored: %q", got)
	}
	press(a, "\x1b[Z") // back to alice (Shift+Tab goes to the previous chat)
	if a.current != "p1" || string(a.input) != "unfinished" {
		t.Fatalf("%q %q", a.current, string(a.input))
	}
	// Sending clears the draft.
	press(a, "\r")
	a.flushDrafts()
	d.dmu.Lock()
	_, still := d.stored["p1"]
	d.dmu.Unlock()
	if still || a.drafts["p1"] != "" {
		t.Fatal("draft survived sending")
	}
	// A command is kept in memory only.
	press(a, "/passwd secret")
	press(a, "\t")
	a.flushDrafts()
	d.dmu.Lock()
	_, leaked := d.stored["p1"]
	d.dmu.Unlock()
	if leaked {
		t.Fatal("command stored as a draft")
	}
}

func TestPinKeyAndOrder(t *testing.T) {
	d := &draftFake{stored: map[string]string{}, pinned: map[string]bool{}}
	a := New(d, false)
	a.load()
	press(a, "\t\t\t")
	press(a, "\x1bp")
	wait(t, func() bool { d.dmu.Lock(); defer d.dmu.Unlock(); return d.pinned["p1"] })

	list := PinFirst([]Contact{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d"}}, []string{"d", "b"})
	got := ""
	for _, c := range list {
		got += c.ID
		if c.Pinned != (c.ID == "d" || c.ID == "b") {
			t.Fatal("flag", c)
		}
	}
	if got != "dbac" {
		t.Fatal(got)
	}
	a.contacts = []Contact{{ID: "p1", Name: "alice", Pinned: true}}
	a.current = ""
	if out := a.render(100, 24); !strings.Contains(out, "★ alice") {
		t.Fatal(out)
	}
}

func TestAltEnterIsNewline(t *testing.T) {
	keys, rest := parseKeys([]byte("\x1b\r"))
	if len(rest) != 0 || len(keys) != 1 || keys[0].code != keyRune || keys[0].r != '\n' {
		t.Fatalf("%+v %q", keys, rest)
	}
}

func TestSanitizeInputShowsLineBreak(t *testing.T) {
	if got := sanitizeInput([]rune("a\nb")); got != "a⏎b" {
		t.Fatalf("%q", got)
	}
}
