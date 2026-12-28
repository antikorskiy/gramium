package core

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/libp2p/go-libp2p/core/peer"

	"gramium/internal/safe"
)

const (
	schemaVersion = 2
	// Cap on senders that are not in the contact list, so strangers cannot fill the disk.
	maxUnknownContacts = 200
)

var ErrContactNotFound = errors.New("contact not found")

type MessageState int

const (
	StatePending   MessageState = 0  // queued, will be retried
	StateDelivered MessageState = 1  // acknowledged by the peer, or received from it
	StateFailed    MessageState = 2  // gave up
	StateSent      MessageState = 3  // written to a 1.0.0 peer, which cannot acknowledge
	StateMailbox   MessageState = 4  // left in the recipient's mailbox
	stateDraft     MessageState = -1 // being queued
)

type Message struct {
	ID        int64
	ContactID int64
	Outgoing  bool
	Text      string // untrusted when incoming: sanitize before display
	Time      time.Time
	State     MessageState
	Group     string // group ID; empty for a direct message
	Sender    string // label of the author in a group history
	Ref       string // short ID of a group message
}

// Contact separates Name, chosen by the local user, from Username, claimed by the peer.
type Contact struct {
	ID            int64
	Name          string // empty for unknown senders
	PeerID        string
	ToxID         string
	Addr          string
	Username      string
	DisplayName   string
	Bio           string
	AvatarHash    string
	ClientName    string
	ClientVersion string
	ClientOS      string
	Status        string
	Features      []string
	LastSeen      time.Time
	Blocked       bool
}

// Label never presents a peer-chosen name as if it were a local contact name.
// Unknown senders are shown with their full peer ID.
func (c Contact) Label() string {
	return c.label(c.PeerID)
}

// ShortLabel abbreviates the ID for narrow places such as a sidebar.
func (c Contact) ShortLabel() string {
	short := c.PeerID
	if len(short) > 8 {
		short = "…" + short[len(short)-8:]
	}
	return c.label(short)
}

func (c Contact) label(id string) string {
	if c.Name != "" {
		return c.Name
	}
	claimed := c.DisplayName
	if claimed == "" {
		claimed = c.Username
	}
	if claimed != "" {
		return fmt.Sprintf("unknown ~%s (%s)", claimed, id)
	}
	return fmt.Sprintf("unknown (%s)", id)
}

const baseSchema = `
    CREATE TABLE IF NOT EXISTS auth (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        display_name TEXT,
        bio TEXT,
        avatar_hash TEXT,
        client_name TEXT,
        client_version TEXT,
        client_os TEXT,
        status TEXT,
        features TEXT,
        created_at INTEGER,
        privkey BLOB
    );
    CREATE TABLE IF NOT EXISTS contacts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        peer_id TEXT UNIQUE,
        tox_id TEXT UNIQUE,
        username TEXT,
        display_name TEXT,
        bio TEXT,
        avatar_hash TEXT,
        client_name TEXT,
        client_version TEXT,
        client_os TEXT,
        status TEXT,
        features TEXT,
        last_seen INTEGER,
        tox_meta_sent BOOLEAN DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        contact_id INTEGER,
        is_outgoing BOOLEAN,
        message TEXT,
        timestamp INTEGER,
        protocol TEXT,
        hash TEXT,
        prev_hash TEXT,
        FOREIGN KEY(contact_id) REFERENCES contacts(id)
    );
    CREATE TABLE IF NOT EXISTS bootstrap_peers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        address TEXT UNIQUE,
        added_at INTEGER
    );
`

func hasColumn(tx *sql.Tx, table, column string) (bool, error) {
	var n int
	err := tx.QueryRow("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?", table, column).Scan(&n)
	return n > 0, err
}

func migrate(db *sql.DB) error {
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS contact_headers (contact_id INTEGER PRIMARY KEY, data TEXT NOT NULL)"); err != nil {
		return err
	}
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS contact_keys (peer_id TEXT PRIMARY KEY, psk BLOB NOT NULL)"); err != nil {
		return err
	}
	// Added without a schema bump: rerunning the name migration on a version 2 database is unsafe.
	if _, err := db.Exec("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)"); err != nil {
		return err
	}
	for _, table := range []string{
		"message_ttl (message_id INTEGER PRIMARY KEY, expires_at INTEGER NOT NULL)",
		"contact_timers (contact_id INTEGER PRIMARY KEY, seconds INTEGER NOT NULL)",
		"verified (peer_id TEXT PRIMARY KEY)",
		"move_pending (contact_id INTEGER PRIMARY KEY, data BLOB NOT NULL, at INTEGER NOT NULL)",
		"pinned (key TEXT PRIMARY KEY, pos INTEGER NOT NULL)",
		"drafts (key TEXT PRIMARY KEY, text TEXT NOT NULL)",
		"trust_log (id INTEGER PRIMARY KEY AUTOINCREMENT, peer_id TEXT NOT NULL, at INTEGER NOT NULL, event TEXT NOT NULL)",
		"group_events (seq INTEGER PRIMARY KEY AUTOINCREMENT, gid TEXT NOT NULL, id TEXT NOT NULL, body BLOB NOT NULL, sig BLOB NOT NULL, UNIQUE (gid, id))",
		"group_local (gid TEXT PRIMARY KEY, hidden INTEGER NOT NULL, leaving INTEGER NOT NULL)",
		"group_invites (hash BLOB PRIMARY KEY, gid TEXT NOT NULL, expires INTEGER NOT NULL)",
		"group_invite_keys (hash BLOB PRIMARY KEY, key BLOB NOT NULL)",
		"chan_keys (gid TEXT PRIMARY KEY, key BLOB NOT NULL)",
		"channel_subs (gid TEXT NOT NULL, peer BLOB NOT NULL, pseudo BLOB NOT NULL, PRIMARY KEY (gid, peer))",
		"contact_mail (contact_id INTEGER PRIMARY KEY, seal_key BLOB NOT NULL, boxes TEXT NOT NULL)",
		"mail_seen (peer TEXT NOT NULL, msg_id TEXT NOT NULL, received INTEGER NOT NULL, PRIMARY KEY (peer, msg_id))",
		"relay_book (peer_id TEXT NOT NULL, relay TEXT NOT NULL, source TEXT NOT NULL, added INTEGER NOT NULL, ok INTEGER NOT NULL, fail INTEGER NOT NULL, last_ok INTEGER NOT NULL, PRIMARY KEY (peer_id, relay))",
		"mailbox (id INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT NOT NULL, sender TEXT NOT NULL, blob BLOB NOT NULL, received INTEGER NOT NULL)",
	} {
		if _, err := db.Exec("CREATE TABLE IF NOT EXISTS " + table); err != nil {
			return err
		}
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version >= schemaVersion {
		return nil
	}
	if _, err := tx.Exec(baseSchema); err != nil {
		return err
	}
	columns := []struct{ table, name, def string }{
		{"messages", "hash", "TEXT"},
		{"messages", "prev_hash", "TEXT"},
		{"messages", "msg_id", "TEXT"},
		{"messages", "state", "INTEGER NOT NULL DEFAULT 1"},
		{"contacts", "local_name", "TEXT"},
		{"contacts", "blocked", "INTEGER NOT NULL DEFAULT 0"},
		{"contacts", "addr", "TEXT"},
	}
	for _, c := range columns {
		ok, err := hasColumn(tx, c.table, c.name)
		if err != nil {
			return err
		}
		if ok {
			continue
		}
		if _, err := tx.Exec("ALTER TABLE " + c.table + " ADD COLUMN " + c.name + " " + c.def); err != nil {
			return err
		}
	}
	// Old builds stored one name per contact. Keep it as the local name, made unique.
	for _, stmt := range []string{
		`UPDATE contacts SET local_name = REPLACE(TRIM(username), ' ', '_') WHERE local_name IS NULL AND TRIM(COALESCE(username, '')) <> ''`,
		`UPDATE contacts SET local_name = local_name || '_' || id WHERE local_name IS NOT NULL AND EXISTS
            (SELECT 1 FROM contacts o WHERE o.id < contacts.id AND o.local_name = contacts.local_name COLLATE NOCASE)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS contacts_local_name ON contacts(local_name COLLATE NOCASE)`,
		`CREATE INDEX IF NOT EXISTS messages_contact ON messages(contact_id, id)`,
	} {
		if _, err := tx.Exec(stmt); err != nil {
			return err
		}
	}
	var total, unhashed int
	if err := tx.QueryRow("SELECT COUNT(*), COUNT(*) - COUNT(hash) FROM messages").Scan(&total, &unhashed); err != nil {
		return err
	}
	if total > 0 && total == unhashed {
		if err := rechain(tx); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- integrity chain ----

type chainRow struct {
	id, contactID, timestamp int64
	outgoing                 bool
	message, protocol        string
	hash, prevHash           string
}

func computeMessageHash(prevHash string, contactID int64, outgoing bool, message string, timestamp int64, protocol string) string {
	data := fmt.Sprintf("%s|%d|%v|%s|%d|%s", prevHash, contactID, outgoing, message, timestamp, protocol)
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}

type querier interface {
	Query(string, ...any) (*sql.Rows, error)
}

func chainRows(q querier) ([]chainRow, error) {
	rows, err := q.Query(`SELECT id, COALESCE(contact_id, 0), COALESCE(is_outgoing, 0), COALESCE(message, ''),
        COALESCE(timestamp, 0), COALESCE(protocol, ''), COALESCE(hash, ''), COALESCE(prev_hash, '')
        FROM messages ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []chainRow
	for rows.Next() {
		var r chainRow
		if err := rows.Scan(&r.id, &r.contactID, &r.outgoing, &r.message, &r.timestamp, &r.protocol, &r.hash, &r.prevHash); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func verifyChain(q querier) error {
	rows, err := chainRows(q)
	if err != nil {
		return err
	}
	prev := ""
	for _, r := range rows {
		if r.prevHash != prev || r.hash != computeMessageHash(prev, r.contactID, r.outgoing, r.message, r.timestamp, r.protocol) {
			return fmt.Errorf("integrity violation at message id %d", r.id)
		}
		prev = r.hash
	}
	return nil
}

func rechain(tx *sql.Tx) error {
	rows, err := chainRows(tx)
	if err != nil {
		return err
	}
	prev := ""
	for _, r := range rows {
		h := computeMessageHash(prev, r.contactID, r.outgoing, r.message, r.timestamp, r.protocol)
		if _, err := tx.Exec("UPDATE messages SET hash = ?, prev_hash = ? WHERE id = ?", h, prev, r.id); err != nil {
			return err
		}
		prev = h
	}
	return nil
}

// VerifyIntegrity detects accidental damage or naive edits. The chain is not keyed,
// so authenticity of the stored file comes from AES-GCM, not from this check.
func (n *Node) VerifyIntegrity() error {
	return verifyChain(n.DB)
}

// ---- contacts ----

const contactColumns = `id, COALESCE(local_name,''), COALESCE(peer_id,''), COALESCE(tox_id,''), COALESCE(addr,''),
    COALESCE(username,''), COALESCE(display_name,''), COALESCE(bio,''), COALESCE(avatar_hash,''),
    COALESCE(client_name,''), COALESCE(client_version,''), COALESCE(client_os,''), COALESCE(status,''),
    COALESCE(features,''), COALESCE(last_seen,0), blocked`

func scanContact(row interface{ Scan(...any) error }) (Contact, error) {
	var c Contact
	var features string
	var lastSeen int64
	err := row.Scan(&c.ID, &c.Name, &c.PeerID, &c.ToxID, &c.Addr, &c.Username, &c.DisplayName, &c.Bio,
		&c.AvatarHash, &c.ClientName, &c.ClientVersion, &c.ClientOS, &c.Status, &features, &lastSeen, &c.Blocked)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrContactNotFound
	}
	if err != nil {
		return c, err
	}
	if features != "" {
		json.Unmarshal([]byte(features), &c.Features)
	}
	if lastSeen > 0 {
		c.LastSeen = time.Unix(lastSeen, 0)
	}
	return c, nil
}

func (n *Node) contactWhere(where string, arg any) (Contact, error) {
	return scanContact(n.DB.QueryRow("SELECT "+contactColumns+" FROM contacts WHERE "+where, arg))
}

// FindContact matches a peer ID, a local name or a Tox ID. Names claimed by peers never match.
func (n *Node) FindContact(identifier string) (Contact, error) {
	name := strings.TrimPrefix(identifier, "gramium:")
	if name == "" {
		return Contact{}, ErrContactNotFound
	}
	// A packed ID looks like a name, so a name is looked up as typed.
	for _, where := range []string{"peer_id = ?", "local_name = ? COLLATE NOCASE", "tox_id = ?"} {
		id := name
		if where == "peer_id = ?" {
			id = trimGramiumPrefix(identifier)
		}
		c, err := n.contactWhere(where, id)
		if !errors.Is(err, ErrContactNotFound) {
			return c, err
		}
	}
	return Contact{}, ErrContactNotFound
}

func (n *Node) Contacts() ([]Contact, error) {
	rows, err := n.DB.Query("SELECT " + contactColumns + " FROM contacts ORDER BY local_name IS NULL, local_name COLLATE NOCASE, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Contact
	for rows.Next() {
		c, err := scanContact(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func validateName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 32 || safe.Text(name, 256) != name {
		return errors.New("name must be 1-32 printable characters")
	}
	if strings.IndexFunc(name, unicode.IsSpace) >= 0 || strings.HasPrefix(name, "/") ||
		strings.HasPrefix(name, "gramium:") || strings.HasPrefix(name, "tox:") {
		return errors.New("name must not contain spaces or start with /, gramium: or tox:")
	}
	if _, err := peer.Decode(trimGramiumPrefix(name)); err == nil {
		return errors.New("name must not be a peer ID")
	}
	return nil
}

// AddContact names a peer. peerID may be a bare ID, gramium:ID or a multiaddress ending in /p2p/ID.
func (n *Node) AddContact(name, peerID, toxID string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	if err := validateName(name); err != nil {
		return err
	}
	peerID = trimGramiumPrefix(peerID)
	addr := ""
	if strings.HasPrefix(peerID, "/") {
		info, err := peer.AddrInfoFromString(peerID)
		if err != nil {
			return fmt.Errorf("invalid address: %w", err)
		}
		addr, peerID = peerID, info.ID.String()
	}
	var peerArg, toxArg any
	if peerID != "" {
		pid, err := peer.Decode(peerID)
		if err != nil {
			return fmt.Errorf("invalid peer ID: %w", err)
		}
		if pid == n.PeerID {
			return errors.New("this is your own ID")
		}
		peerID = pid.String()
		peerArg = peerID
	}
	if toxID != "" {
		toxArg = toxID
	}
	if peerArg == nil && toxArg == nil {
		return errors.New("both peer_id and tox_id are empty")
	}

	var id int64
	err := n.DB.QueryRow("SELECT id FROM contacts WHERE peer_id = ? OR tox_id = ?", peerArg, toxArg).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = n.DB.Exec("INSERT INTO contacts (local_name, peer_id, tox_id, addr) VALUES (?, ?, ?, NULLIF(?, ''))",
			name, peerArg, toxArg, addr)
	case err == nil:
		_, err = n.DB.Exec(`UPDATE contacts SET local_name = ?, tox_id = COALESCE(?, tox_id),
            addr = COALESCE(NULLIF(?, ''), addr) WHERE id = ?`, name, toxArg, addr, id)
	}
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return fmt.Errorf("name %q is already used by another contact", name)
		}
		return err
	}
	return n.save()
}

// RemoveContact deletes a contact with its history, including queued messages.
func (n *Node) RemoveContact(identifier string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if err != nil {
		return err
	}
	if n.IsSelf(c.PeerID) {
		return errors.New("the Saved chat cannot be removed; /clear Saved deletes its messages")
	}
	tx, err := n.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Only rebuild a chain that was intact, so that earlier damage is not hidden.
	intact := verifyChain(tx) == nil
	if _, err := tx.Exec("DELETE FROM messages WHERE contact_id = ?", c.ID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM contact_keys WHERE peer_id = ?", c.PeerID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM contact_headers WHERE contact_id = ?", c.ID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM contact_timers WHERE contact_id = ?", c.ID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM verified WHERE peer_id = ?", c.PeerID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM message_ttl WHERE message_id NOT IN (SELECT id FROM messages)"); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM contact_mail WHERE contact_id = ?", c.ID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM mailbox WHERE recipient = ?", c.PeerID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM contacts WHERE id = ?", c.ID); err != nil {
		return err
	}
	if intact {
		if err := rechain(tx); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return n.save()
}

// SetBlocked blocks or unblocks a contact or any peer ID.
func (n *Node) SetBlocked(identifier string, blocked bool) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	c, err := n.FindContact(identifier)
	if errors.Is(err, ErrContactNotFound) {
		pid, decodeErr := peer.Decode(trimGramiumPrefix(identifier))
		if decodeErr != nil {
			return err
		}
		_, err = n.DB.Exec("INSERT INTO contacts (peer_id, blocked) VALUES (?, ?)", pid.String(), blocked)
	} else if err == nil {
		_, err = n.DB.Exec("UPDATE contacts SET blocked = ? WHERE id = ?", blocked, c.ID)
	}
	if err != nil {
		return err
	}
	return n.save()
}

// ensureContact returns the row for a peer, creating an unnamed one if needed.
func (n *Node) ensureContact(peerID string, limitUnknown bool) (Contact, error) {
	c, err := n.contactWhere("peer_id = ?", peerID)
	if !errors.Is(err, ErrContactNotFound) {
		return c, err
	}
	if limitUnknown {
		var unknown int
		if err := n.DB.QueryRow("SELECT COUNT(*) FROM contacts WHERE local_name IS NULL AND blocked = 0").Scan(&unknown); err != nil {
			return c, err
		}
		if unknown >= maxUnknownContacts {
			return c, errors.New("too many unknown senders")
		}
	}
	if _, err := n.DB.Exec("INSERT OR IGNORE INTO contacts (peer_id) VALUES (?)", peerID); err != nil {
		return c, err
	}
	return n.contactWhere("peer_id = ?", peerID)
}

// updateContactMeta stores what the peer says about itself. It never touches local_name.
func (n *Node) updateContactMeta(contactID int64, m *PeerMeta) error {
	n.noteIdentityChange(contactID, m)
	var features []string
	for i := 0; i < len(m.Features) && i < 16; i++ {
		features = append(features, safe.Text(m.Features[i], 32))
	}
	featuresJSON, _ := json.Marshal(features)
	_, err := n.DB.Exec(`UPDATE contacts SET username = ?, display_name = ?, bio = ?, avatar_hash = ?,
        client_name = ?, client_version = ?, client_os = ?, status = ?, features = ?, last_seen = ? WHERE id = ?`,
		safe.Text(m.Username, 64), safe.Text(m.DisplayName, 64), safe.Text(m.Bio, 512), safe.Text(m.AvatarHash, 128),
		safe.Text(m.ClientName, 32), safe.Text(m.ClientVersion, 32), safe.Text(m.ClientOS, 32),
		safe.Text(m.Status, 64), string(featuresJSON), time.Now().Unix(), contactID)
	if err != nil {
		return err
	}
	if err := n.storeContactHeaders(contactID, m.Headers); err != nil {
		return err
	}
	err = n.storeContactMail(contactID, m)
	n.noteRelayHints(contactID, m)
	return err
}

// ---- messages ----

func (n *Node) insertMessage(contactID int64, outgoing bool, text, msgID string, state MessageState) (Message, error) {
	tx, err := n.DB.Begin()
	if err != nil {
		return Message{}, err
	}
	defer tx.Rollback()

	var prev sql.NullString
	err = tx.QueryRow("SELECT hash FROM messages ORDER BY id DESC LIMIT 1").Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Message{}, err
	}
	now := time.Now()
	hash := computeMessageHash(prev.String, contactID, outgoing, text, now.Unix(), "gramium")
	res, err := tx.Exec(`INSERT INTO messages (contact_id, is_outgoing, message, timestamp, protocol, hash, prev_hash, msg_id, state)
        VALUES (?, ?, ?, ?, 'gramium', ?, ?, ?, ?)`,
		contactID, outgoing, text, now.Unix(), hash, prev.String, msgID, state)
	if err != nil {
		return Message{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Message{}, err
	}
	if err := tx.Commit(); err != nil {
		return Message{}, err
	}
	return Message{ID: id, ContactID: contactID, Outgoing: outgoing, Text: text, Time: now, State: state}, nil
}

// History returns the last limit messages with a contact, oldest first.
func (n *Node) History(identifier string, limit int) ([]Message, error) {
	c, err := n.FindContact(identifier)
	if err != nil {
		return nil, err
	}
	return n.historyOf(c, limit)
}

// historyOf returns the last limit messages of a contact (limit -1: all), oldest first.
func (n *Node) historyOf(c Contact, limit int) ([]Message, error) {
	rows, err := n.DB.Query(`SELECT id, COALESCE(is_outgoing,0), COALESCE(message,''), COALESCE(timestamp,0), state
        FROM messages WHERE contact_id = ? ORDER BY id DESC LIMIT ?`, c.ID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Message
	for rows.Next() {
		m := Message{ContactID: c.ID}
		var ts int64
		if err := rows.Scan(&m.ID, &m.Outgoing, &m.Text, &ts, &m.State); err != nil {
			return nil, err
		}
		// Old builds saved padded bytes in anonymity mode.
		m.Text = string(safe.Unpad([]byte(m.Text)))
		m.Time = time.Unix(ts, 0)
		out = append(out, m)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}
