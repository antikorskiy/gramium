// Package tui is a small full-screen chat interface that needs only ANSI escapes.
package tui

import (
	"encoding/base64"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"gramium/internal/clip"
	"gramium/internal/sound"
)

// Style colours a line of console output.
type Style int

const (
	Plain Style = iota
	Info
	Good
	Warn
	Bad
	Dim
	QR // black on white; never wrapped
)

type Contact struct {
	ID      string // stable identifier passed back to the Backend
	Name    string
	Unknown bool
	Blocked bool
	Group   bool
	// Fingerprint is the short key code both sides see; Verified means the user checked it.
	Fingerprint string
	Emoji       string
	Pinned      bool
	Verified    bool
}

// Line is one row of the metrics view.
type Line struct {
	Style Style
	Text  string
}

// Field is one line of the profile: what it is, and the value that can be copied.
type Field struct {
	Label string
	Value string
}

// profileView is the ID of the profile view.
const profileView = "\x00profile"

// metricsView is the ID of the metrics view; no contact can have it.
const metricsView = "\x00metrics"

type Message struct {
	Outgoing bool
	Text     string
	Time     time.Time
	Mark     string // for example "queued"
	Who      string // author in a group chat
}

// Console is what a command uses to talk to the user.
type Console interface {
	Print(style Style, text string)
	// Ask blocks until the user answers. It returns ErrCancelled on Esc or exit.
	Ask(prompt string, secret bool) (string, error)
	// Current is the ID of the chat the command was typed in, or empty.
	Current() string
}

// Backend is implemented by the application. Methods are called off the UI lock.
type Backend interface {
	Contacts() ([]Contact, error)
	History(id string) ([]Message, error)
	Status() []string
	Metrics() []Line
	Send(id, text string) error // must not wait for delivery
	Command(line string, c Console) (quit bool, err error)
}

// Drafter is an optional part of Backend: unsent text survives switching chats and restarts.
type Drafter interface {
	Drafts() map[string]string
	SetDraft(id, text string)
}

// Pinner is an optional part of Backend: pinned chats stay at the top of the list.
type Pinner interface {
	SetPinned(id string, on bool) error
}

// Locker is an optional part of Backend: the screen locks after inactivity and
// Unlock must verify the user (it may call c.Ask).
type Locker interface {
	LockAfter() time.Duration // zero: never
	Unlock(c Console) error
}

var ErrCancelled = errors.New("cancelled")

const (
	maxLog     = 2000
	maxHistory = 100
)

type logLine struct {
	style Style
	text  string
	view  string // chat that should also show this line
	at    time.Time
}

type prompt struct {
	label  string
	secret bool
	answer chan string
}

type App struct {
	backend Backend
	color   bool

	mu           sync.Mutex
	contacts     []Contact
	messages     []Message
	status       []string
	metrics      []Line
	log          []logLine
	unread       map[string]int
	current      string // contact ID; empty means the console
	openedAt     time.Time
	cmdView      string // chat the running command was typed in
	input        []rune
	cursor       int
	history      []string
	histPos      int
	scroll       int
	profile      []Field
	locked       bool
	drafts       map[string]string
	draftsDirty  map[string]bool
	draftsLoaded bool
	unlocking    bool
	lockNote     string
	lastInput    time.Time
	profSel      int
	profileStart []int // first body line of each field, and the line after its last
	profileEnd   []int
	toCopy       string
	flash        string
	flashUntil   time.Time
	wantMore     bool // scrolled to the top: load older messages

	// Layout of the last frame, for mouse clicks.
	w, h       int
	side       int // sidebar width, 0 if hidden
	sideFirst  int // first sidebar entry shown
	labelW     int // width of the prompt label
	inputStart int // first input rune shown
	mouse      bool
	markdown   bool // render Markdown, LaTeX and other markup in messages
	spoilers   bool // show ||spoilers||

	// Commands are completed with Tab at the start of a line starting with /.
	Commands []string
	prompts  []*prompt
	pasting  bool
	busy     bool
	asking   bool // the running command will ask a question
	warned   bool // told the user to wait for the command
	ring     bool // sound the terminal bell at the next draw
	closed   bool

	redraw  chan struct{}
	refresh chan struct{}
	done    chan struct{}
}

func New(backend Backend, color bool) *App {
	return &App{
		backend:   backend,
		color:     color,
		unread:    make(map[string]int),
		redraw:    make(chan struct{}, 1),
		refresh:   make(chan struct{}, 1),
		done:      make(chan struct{}),
		mouse:     true,
		markdown:  true,
		lastInput: time.Now(),
	}
}

// SetMouse turns mouse reporting on or off. Off lets the terminal select text.
func (a *App) SetMouse(on bool) {
	a.mu.Lock()
	a.mouse = on
	a.mu.Unlock()
	signal(a.redraw)
}

// SetMarkdown turns the rendering of markup in messages on or off, and shows or hides spoilers.
func (a *App) SetMarkdown(on, spoilers bool) {
	a.mu.Lock()
	a.markdown, a.spoilers = on, spoilers
	a.mu.Unlock()
	signal(a.redraw)
}

func (a *App) wantMouse() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.mouse
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// Print adds text to the console. Output of a command is also shown in the chat it was typed in.
func (a *App) Print(style Style, text string) {
	a.mu.Lock()
	view := ""
	if a.busy {
		view = a.cmdView
	}
	a.addLines(view, style, text)
	a.mu.Unlock()
	signal(a.redraw)
}

// Notify adds text that no command of the user produced. It goes to the console,
// or to the chat it is about, never into whichever chat a command is running in.
func (a *App) Notify(chat string, style Style, text string) {
	a.mu.Lock()
	a.addLines(chat, style, text)
	a.mu.Unlock()
	signal(a.redraw)
}

// asksQuestion reports whether a command will prompt, so that what is typed
// meanwhile may be a password or a yes, not a message.
func asksQuestion(command string) bool {
	f := strings.Fields(command)
	switch f[0] {
	case "/changepass", "/purge", "/decryptdb", "/clear":
		return true
	case "/group":
		return len(f) > 1 && f[1] == "leave"
	}
	return false
}

// echo is how a command is shown to its author, without secrets.
func echo(command string) string {
	f := strings.Fields(command)
	switch {
	case f[0] == "/key" && len(f) > 2:
		return "/key …"
	case f[0] == "/proxy" && len(f) > 1:
		return "/proxy …"
	case f[0] == "/group" && len(f) > 2 && f[1] == "join":
		return "/group join …"
	}
	return command
}

// addLines is called with the lock held.
func (a *App) addLines(view string, style Style, text string) {
	now := time.Now()
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		a.log = append(a.log, logLine{style, line, view, now})
	}
	if len(a.log) > maxLog {
		a.log = a.log[len(a.log)-maxLog:]
	}
}

// Current implements Console.
func (a *App) Current() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cmdView
}

func (a *App) Ask(label string, secret bool) (string, error) {
	p := &prompt{label: label, secret: secret, answer: make(chan string, 1)}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return "", ErrCancelled
	}
	a.prompts = append(a.prompts, p)
	a.input, a.cursor = nil, 0
	a.mu.Unlock()
	signal(a.redraw)
	select {
	case s, ok := <-p.answer:
		if !ok {
			return "", ErrCancelled
		}
		return s, nil
	case <-a.done:
		return "", ErrCancelled
	}
}

// Open shows a chat.
func (a *App) Open(id string) {
	a.mu.Lock()
	a.open(id)
	a.mu.Unlock()
	signal(a.redraw)
}

// Incoming tells the UI that the history of a contact changed.
func (a *App) Incoming(id string, isNew bool) {
	a.mu.Lock()
	if isNew && id != a.current {
		a.unread[id]++
	}
	a.mu.Unlock()
	signal(a.refresh)
}

// Ring plays the notification sound, for a new message.
func (a *App) Ring() {
	a.mu.Lock()
	a.ring = true
	a.mu.Unlock()
	signal(a.redraw)
}

func (a *App) takeRing() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	ring := a.ring
	a.ring = false
	return ring
}

// Close stops Run. It is safe to call from any goroutine and more than once.
func (a *App) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.closed {
		a.closed = true
		close(a.done)
	}
}

func (a *App) load() {
	a.mu.Lock()
	id := a.current
	a.mu.Unlock()

	contacts, err := a.backend.Contacts()
	var messages []Message
	if err == nil && id != "" && id != metricsView && id != profileView {
		messages, err = a.backend.History(id)
	}
	var metrics []Line
	if id == metricsView {
		metrics = a.backend.Metrics()
	}
	var profile []Field
	if p, ok := a.backend.(interface{ Profile() []Field }); ok && id == profileView {
		profile = p.Profile()
	}
	status := a.backend.Status()
	var stored map[string]string
	a.mu.Lock()
	needDrafts := !a.draftsLoaded
	a.mu.Unlock()
	if d, ok := a.backend.(Drafter); ok && needDrafts {
		stored = d.Drafts()
	}

	a.mu.Lock()
	if needDrafts && !a.draftsLoaded {
		a.draftsLoaded = true
		if a.drafts == nil {
			a.drafts, a.draftsDirty = map[string]string{}, map[string]bool{}
		}
		for id, text := range stored {
			if _, mine := a.drafts[id]; !mine {
				a.drafts[id] = text
			}
		}
	}
	a.status = status
	if err == nil {
		a.contacts = contacts
		if a.current == id {
			a.messages, a.metrics = messages, metrics
			if id == profileView {
				a.profile = profile
				a.profSel = min(a.profSel, max(len(profile)-1, 0))
			}
			// A removed contact has no chat any more.
			if id != "" && id != metricsView && id != profileView && !a.has(id) {
				a.open("")
			}
		}
	}
	a.mu.Unlock()
	signal(a.redraw)
}

// Run draws the interface and handles input until the user quits.
func (a *App) Run(in io.Reader, out io.Writer, size func() (int, int, error)) error {
	// Alternate screen and bracketed paste; both are undone on return.
	io.WriteString(out, "\x1b[?1049h\x1b[?2004h\x1b[?1007h")
	defer io.WriteString(out, "\x1b[0m\x1b[?1006l\x1b[?1000l\x1b[?2004l\x1b[?1007l\x1b[?1049l\x1b[?25h")
	mouseOn := false
	defer a.Close()
	defer a.flushDrafts()

	chunks := make(chan []byte)
	go func() {
		defer close(chunks)
		buf := make([]byte, 4096)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				select {
				case chunks <- append([]byte(nil), buf[:n]...):
				case <-a.done:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	go func() {
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			a.load()
			a.checkLock()
			a.flushDrafts()
			select {
			case <-a.done:
				return
			case <-a.refresh:
			case <-tick.C:
			}
		}
	}()

	resize := time.NewTicker(200 * time.Millisecond)
	defer resize.Stop()
	var pending []byte
	var w, h int
	draw := func() {
		if nw, nh, err := size(); err == nil && nw > 0 && nh > 0 {
			w, h = nw, nh
		}
		if text, label := a.takeCopy(); text != "" {
			// The terminal's clipboard (OSC 52) also works over SSH; the system tools
			// cover terminals that ignore it.
			io.WriteString(out, "\x1b]52;c;"+base64.StdEncoding.EncodeToString([]byte(text))+"\x07")
			go func() {
				if err := clip.Write(text); err != nil {
					a.setFlash("Copied " + label + " through the terminal; if pasting gives nothing, hold Shift and select")
				} else {
					a.setFlash("Copied " + label)
				}
			}()
		}
		if a.takeRing() {
			if !sound.Play() {
				io.WriteString(out, "\a") // no player: the terminal's own bell
			}
		}
		if want := a.wantMouse(); want != mouseOn {
			mouseOn = want
			if want { // button and wheel reports, SGR coordinates
				io.WriteString(out, "\x1b[?1000h\x1b[?1006h")
			} else {
				io.WriteString(out, "\x1b[?1006l\x1b[?1000l")
			}
		}
		if w > 0 {
			io.WriteString(out, a.render(w, h))
		}
	}
	draw()
	for {
		select {
		case <-a.done:
			return nil
		case chunk, ok := <-chunks:
			if !ok {
				return nil
			}
			var keys []key
			keys, pending = parseKeys(append(pending, chunk...))
			for i, k := range keys {
				// Terminals without bracketed paste deliver a paste as one chunk of
				// characters with line breaks inside: those must not send anything.
				if k.code == keyEnter && i < len(keys)-1 && keys[i+1].code == keyRune {
					k = key{code: keyRune, r: ' '}
				}
				if a.handle(k) {
					return nil
				}
			}
			draw()
		case <-a.redraw:
			draw()
		case <-resize.C:
			if nw, nh, err := size(); err == nil && (nw != w || nh != h) {
				io.WriteString(out, "\x1b[2J")
				draw()
			}
		}
	}
}

// handle applies one key and reports whether to quit.
func (a *App) handle(k key) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	quit := a.dispatch(k)
	a.syncDraft()
	return quit
}

// dispatch is handle with the lock held.
// Lock hides everything until the user unlocks.
func (a *App) Lock() {
	a.mu.Lock()
	if _, ok := a.backend.(Locker); ok {
		a.locked, a.lockNote = true, ""
		a.input, a.cursor = nil, 0
	}
	a.mu.Unlock()
	signal(a.redraw)
}

// checkLock locks the screen after the configured idle time.
func (a *App) checkLock() {
	lk, ok := a.backend.(Locker)
	if !ok {
		return
	}
	after := lk.LockAfter()
	a.mu.Lock()
	idle := after > 0 && !a.locked && len(a.prompts) == 0 && time.Since(a.lastInput) >= after
	a.mu.Unlock()
	if idle {
		a.Lock()
	}
}

func (a *App) unlock() {
	err := a.backend.(Locker).Unlock(a)
	a.mu.Lock()
	a.unlocking = false
	if err == nil {
		a.locked, a.lockNote = false, ""
		a.input, a.cursor = nil, 0
	} else if !errors.Is(err, ErrCancelled) {
		a.lockNote = sanitize(err.Error())
	}
	a.lastInput = time.Now()
	a.mu.Unlock()
	signal(a.redraw)
}

func (a *App) dispatch(k key) bool {
	a.lastInput = time.Now()
	if a.locked && len(a.prompts) == 0 {
		if !a.unlocking {
			a.unlocking = true
			go a.unlock()
		}
		return false
	}
	var asking *prompt
	if len(a.prompts) > 0 {
		asking = a.prompts[0]
	}
	if a.pasting && k.code != keyRune && k.code != keyPasteEnd {
		// Whatever else arrives inside a paste is text: breaks and tabs become spaces.
		if k.code == keyEnter || k.code == keyTab {
			a.insert(' ')
		}
		return false
	}
	switch k.code {
	case keyRune:
		a.insert(k.r)
	case keyPasteStart:
		a.pasting = true
	case keyPasteEnd:
		a.pasting = false
	case keyEnter:
		if a.pasting { // a pasted newline must not send
			// A pasted block of text stays multi-line, except in a prompt or a command.
			if len(a.prompts) == 0 && !strings.HasPrefix(strings.TrimSpace(string(a.input)), "/") && a.markdown {
				a.insert('\n')
			} else {
				a.insert(' ')
			}
			return false
		}
		if a.current == profileView && len(a.input) == 0 && asking == nil {
			a.copyField(a.profSel)
			return false
		}
		a.submit()
	case keyPaste:
		go a.pasteFromClipboard()
	case keyBackspace:
		if a.cursor > 0 {
			a.input = append(a.input[:a.cursor-1], a.input[a.cursor:]...)
			a.cursor--
		}
	case keyDelete:
		if a.cursor < len(a.input) {
			a.input = append(a.input[:a.cursor], a.input[a.cursor+1:]...)
		}
	case keyLeft:
		a.cursor = max(a.cursor-1, 0)
	case keyRight:
		a.cursor = min(a.cursor+1, len(a.input))
	case keyHome:
		if len(a.input) == 0 && asking == nil {
			return a.dispatch(key{code: keyTop})
		}
		a.cursor = 0
	case keyEnd:
		if len(a.input) == 0 && asking == nil {
			return a.dispatch(key{code: keyBottom})
		}
		a.cursor = len(a.input)
	case keyClearLine:
		a.input, a.cursor = nil, 0
	case keyDeleteWord:
		i := a.cursor
		for i > 0 && a.input[i-1] == ' ' {
			i--
		}
		for i > 0 && a.input[i-1] != ' ' {
			i--
		}
		a.input = append(a.input[:i], a.input[a.cursor:]...)
		a.cursor = i
	case keyUp, keyDown:
		if a.current == profileView && len(a.input) == 0 && asking == nil && len(a.profile) > 0 {
			a.moveProfile(map[keyCode]int{keyUp: -1, keyDown: 1}[k.code])
			return false
		}
		// While browsing earlier commands the arrows keep browsing; otherwise they scroll.
		if asking == nil && a.histPos < len(a.history) {
			return a.dispatch(key{code: map[keyCode]keyCode{keyUp: keyHistoryBack, keyDown: keyHistoryForward}[k.code]})
		}
		a.scrollBy(map[keyCode]int{keyUp: 1, keyDown: -1}[k.code])
	case keyKillEnd:
		a.input = a.input[:a.cursor]
	case keyHelp:
		if asking == nil && !a.busy {
			a.input, a.cursor = []rune("/help"), 5
			a.submit()
		}
	case keyTop, keyBottom:
		if a.current != metricsView {
			a.scroll = 0
			if k.code == keyTop {
				a.scroll = 1 << 30 // the renderer limits it
			}
		}
	case keyPrevChat:
		a.cycle(-1)
	case keyNextChat:
		a.cycle(1)
	case keyJump:
		// Alt+1 is the console, Alt+2 the metrics, then the chats.
		if ids := a.chatIDs(); int(k.r-'1') < len(ids) {
			a.open(ids[k.r-'1'])
		}
	case keyPin:
		if p, ok := a.backend.(Pinner); ok && a.current != "" && a.current != metricsView && a.current != profileView {
			id, on := a.current, true
			for _, c := range a.contacts {
				if c.ID == id {
					on = !c.Pinned
				}
			}
			go func() {
				if err := p.SetPinned(id, on); err == nil {
					signal(a.refresh)
				}
			}()
		}
	case keyUnread:
		ids := a.chatIDs()
		at := slices.Index(ids, a.current)
		for i := 1; i <= len(ids); i++ {
			if id := ids[(at+i)%len(ids)]; a.unread[id] > 0 {
				a.open(id)
				break
			}
		}
	case keyHistoryBack, keyHistoryForward:
		if asking != nil || len(a.history) == 0 {
			return false
		}
		if k.code == keyHistoryBack {
			a.histPos = max(a.histPos-1, 0)
		} else {
			a.histPos = min(a.histPos+1, len(a.history))
		}
		a.input = nil
		if a.histPos < len(a.history) {
			a.input = []rune(a.history[a.histPos])
		}
		a.cursor = len(a.input)
	case keyPageUp:
		a.scrollBy(10)
	case keyPageDown:
		a.scrollBy(-10)
	case keyMouse:
		a.mouseEvent(k)
	case keyWordLeft:
		for a.cursor > 0 && a.input[a.cursor-1] == ' ' {
			a.cursor--
		}
		for a.cursor > 0 && a.input[a.cursor-1] != ' ' {
			a.cursor--
		}
	case keyWordRight:
		for a.cursor < len(a.input) && a.input[a.cursor] == ' ' {
			a.cursor++
		}
		for a.cursor < len(a.input) && a.input[a.cursor] != ' ' {
			a.cursor++
		}
	case keyTab:
		if asking == nil && len(a.input) > 0 && a.input[0] == '/' {
			a.complete()
		} else {
			a.cycle(1)
		}
	case keyBackTab:
		a.cycle(-1)
	case keyEsc:
		if asking != nil {
			a.cancelPrompt()
		} else {
			a.open("")
		}
	case keyQuit:
		if asking == nil {
			return true
		}
		a.cancelPrompt()
	case keyRedraw:
		signal(a.refresh)
	}
	return false
}

// scrollBy moves the view up for a positive number of lines. Chats are measured
// from the bottom, metrics from the top. The renderer limits the far end.
func (a *App) scrollBy(lines int) {
	if a.current == metricsView {
		lines = -lines
	}
	a.scroll = max(a.scroll+lines, 0)
	a.wantMore = lines > 0 && a.current != "" && a.current != metricsView && a.current != profileView
}

// mouseEvent: the wheel scrolls, a left click chooses a chat, the "lines below" hint
// or a place in the input line.
func (a *App) mouseEvent(k key) {
	switch b := k.btn &^ 28; { // without the shift, alt and ctrl bits
	case b == 64:
		a.scrollBy(3)
	case b == 65:
		a.scrollBy(-3)
	case b == 0 && k.press && a.w > 0:
		switch {
		case k.y >= 2 && k.y <= a.h-2 && a.side > 0 && k.x <= a.side:
			if entries := a.sideEntries(); a.sideFirst+k.y-2 < len(entries) {
				a.open(entries[a.sideFirst+k.y-2].ID)
			}
		case a.current == profileView && k.y >= 2 && k.y <= a.h-2 && k.x > a.side:
			line := k.y - 2 + a.scroll
			for i := range a.profileStart {
				if line >= a.profileStart[i] && line < a.profileEnd[i] {
					a.copyField(i)
				}
			}
		case k.y == a.h-1 && a.scroll > 0:
			a.scroll = 0
		case k.y == a.h && len(a.prompts) == 0 || k.y == a.h:
			target, at := k.x-1-a.labelW, 0
			i := a.inputStart
			for ; i < len(a.input) && at+width(string(a.input[i])) <= target; i++ {
				at += width(string(a.input[i]))
			}
			a.cursor = min(max(i, 0), len(a.input))
		}
	}
}

// complete finishes the word before the cursor: a command, or a contact or group.
func (a *App) complete() {
	start := a.cursor
	for start > 0 && a.input[start-1] != ' ' {
		start--
	}
	prefix := strings.ToLower(string(a.input[start:a.cursor]))
	var found []string
	if start == 0 {
		for _, c := range a.Commands {
			found = append(found, c)
		}
	} else {
		for _, c := range a.contacts {
			if c.Group {
				found = append(found, "#"+c.Name)
			} else if c.Name != "" && !c.Unknown {
				found = append(found, c.Name)
			}
		}
	}
	found = slices.DeleteFunc(found, func(s string) bool { return !strings.HasPrefix(strings.ToLower(s), prefix) })
	slices.Sort(found)
	if len(found) == 0 {
		return
	}
	common := found[0]
	for _, s := range found[1:] {
		for !strings.HasPrefix(strings.ToLower(s), strings.ToLower(common)) {
			common = common[:len(common)-1]
		}
	}
	text := common
	if len(found) == 1 {
		text += " "
	} else {
		a.addLines(a.current, Dim, strings.Join(found, "  "))
	}
	a.input = append(append(append([]rune(nil), a.input[:start]...), []rune(text)...), a.input[a.cursor:]...)
	a.cursor = start + len([]rune(text))
}

func (a *App) insert(r rune) {
	if len(a.input) >= 4096 {
		return
	}
	a.input = append(a.input[:a.cursor], append([]rune{r}, a.input[a.cursor:]...)...)
	a.cursor++
}

func (a *App) cancelPrompt() {
	close(a.prompts[0].answer)
	a.prompts = a.prompts[1:]
	a.input, a.cursor = nil, 0
}

// syncDraft remembers the typed text as the draft of the current chat.
func (a *App) syncDraft() {
	if len(a.prompts) > 0 || a.locked || a.backend == nil {
		return
	}
	text := string(a.input)
	if a.drafts[a.current] == text {
		return
	}
	if a.drafts == nil {
		a.drafts, a.draftsDirty = map[string]string{}, map[string]bool{}
	}
	if text == "" {
		delete(a.drafts, a.current)
	} else {
		a.drafts[a.current] = text
	}
	a.draftsDirty[a.current] = true
}

// flushDrafts hands changed drafts to the backend. Commands are never stored: a line
// that starts with a slash may hold something private.
func (a *App) flushDrafts() {
	d, ok := a.backend.(Drafter)
	a.mu.Lock()
	pending := map[string]string{}
	for id := range a.draftsDirty {
		pending[id] = a.drafts[id]
	}
	a.draftsDirty = map[string]bool{}
	a.mu.Unlock()
	if !ok {
		return
	}
	for id, text := range pending {
		if id == "" || id == metricsView || id == profileView || strings.HasPrefix(text, "/") {
			text = ""
		}
		d.SetDraft(id, text)
	}
}

func (a *App) open(id string) {
	a.syncDraft()
	if id != a.current {
		a.input, a.cursor = []rune(a.drafts[id]), len([]rune(a.drafts[id]))
	}
	a.current, a.messages, a.metrics, a.scroll = id, nil, nil, 0
	a.openedAt = time.Now()
	delete(a.unread, id)
	signal(a.refresh)
}

func (a *App) moveProfile(step int) {
	a.profSel = min(max(a.profSel+step, 0), len(a.profile)-1)
	if a.profSel < len(a.profileStart) {
		line, room := a.profileStart[a.profSel], max(a.h-5, 1)
		if line < a.scroll {
			a.scroll = line
		} else if line > a.scroll+room {
			a.scroll = line - room
		}
	}
}

// copyField asks the main loop to put a profile value on the clipboard.
func (a *App) copyField(i int) {
	if i < 0 || i >= len(a.profile) {
		return
	}
	a.profSel = i
	a.toCopy = a.profile[i].Value
	a.setFlashLocked("Copying " + a.profile[i].Label + "…")
}

func (a *App) setFlashLocked(text string) {
	a.flash, a.flashUntil = text, time.Now().Add(5*time.Second)
	time.AfterFunc(5*time.Second+50*time.Millisecond, func() { signal(a.redraw) })
	signal(a.redraw)
}

func (a *App) setFlash(text string) {
	a.mu.Lock()
	a.setFlashLocked(text)
	a.mu.Unlock()
}

// pasteFromClipboard inserts the system clipboard at the cursor. It runs off the UI lock.
func (a *App) pasteFromClipboard() {
	text, err := clip.Read()
	if err != nil {
		a.setFlash("Clipboard unavailable: use the terminal's own paste")
		return
	}
	a.mu.Lock()
	for _, r := range clip.Sanitize(text) {
		a.insert(r)
	}
	a.mu.Unlock()
	signal(a.redraw)
}

// takeCopy returns text waiting for the clipboard.
func (a *App) takeCopy() (text, label string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	text, a.toCopy = a.toCopy, ""
	if text != "" && a.profSel < len(a.profile) {
		label = a.profile[a.profSel].Label
	}
	return text, label
}

func (a *App) chatIDs() []string {
	ids := []string{"", metricsView, profileView}
	for _, c := range a.contacts {
		ids = append(ids, c.ID)
	}
	return ids
}

func (a *App) cycle(step int) {
	ids := a.chatIDs()
	at := 0
	for i, id := range ids {
		if id == a.current {
			at = i
		}
	}
	a.open(ids[(at+step+len(ids))%len(ids)])
}

func (a *App) has(id string) bool {
	for _, c := range a.contacts {
		if c.ID == id {
			return true
		}
	}
	return false
}

// submit is called with the lock held.
func (a *App) submit() {
	text := string(a.input)
	if len(a.prompts) > 0 {
		a.prompts[0].answer <- text
		a.prompts = a.prompts[1:]
		a.input, a.cursor = nil, 0
		return
	}
	// Invisible characters pasted before a slash must not turn a command into a message.
	text = strings.TrimFunc(text, func(r rune) bool { return unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) })
	if text == "" {
		return
	}
	command := strings.HasPrefix(text, "/")
	if command && !strings.HasPrefix(text, "/send ") {
		text = strings.Join(strings.Fields(text), " ") // a command is one line
	}
	if a.busy && (command || a.asking) {
		if !a.warned { // the input is kept
			a.warned = true
			a.addLines(a.current, Dim, "Wait for the command to finish, then press Enter again")
		}
		return
	}
	a.input, a.cursor, a.scroll = nil, 0, 0
	// Command output belongs to the console, not to the metrics view.
	if a.current == metricsView {
		a.open("")
		if !command {
			a.addLines("", Warn, "Press Tab to choose a contact, or type /help")
			return
		}
	}
	// Lines that may carry a proxy password or a shared key are not remembered.
	if !(strings.HasPrefix(text, "/proxy") && strings.Contains(text, "@")) && !strings.HasPrefix(text, "/key ") {
		a.history = append(a.history, text)
		if len(a.history) > maxHistory {
			a.history = a.history[1:]
		}
	}
	a.histPos = len(a.history)

	current := a.current
	if !command {
		if current == "" {
			a.addLines("", Warn, "Press Tab to choose a contact, or type /help")
			return
		}
		go func() {
			if err := a.backend.Send(current, text); err != nil {
				a.mu.Lock()
				a.addLines(current, Bad, err.Error())
				a.mu.Unlock()
			}
			signal(a.refresh)
		}()
		return
	}
	// Stay in the chat; the output appears under its messages.
	a.busy, a.cmdView = true, current
	a.asking, a.warned = asksQuestion(text), false
	a.addLines(current, Dim, "› "+echo(text)+"  (only you see this)")
	go func() {
		quit, err := a.backend.Command(text, a)
		if err != nil {
			a.Print(Bad, err.Error())
		}
		a.mu.Lock()
		a.busy, a.asking = false, false
		a.mu.Unlock()
		if quit {
			a.Close()
		}
		signal(a.refresh)
	}()
}
