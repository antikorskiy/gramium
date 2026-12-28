package core

import (
	"database/sql"
	"encoding/json"
	"errors"

	"gramium/internal/safe"
)

// Header is a user-defined name and value shared with contacts.
type Header = safe.Header

// loadHeaders reads the local user's headers into the profile.
func (n *Node) loadHeaders() error {
	var data string
	err := n.DB.QueryRow("SELECT value FROM settings WHERE key = 'headers'").Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []Header
	if err := json.Unmarshal([]byte(data), &list); err != nil {
		return err
	}
	n.myMeta.Headers = safe.ReadHeaders(list)
	return nil
}

// SetHeader adds or replaces one of your headers; an empty value removes it.
func (n *Node) SetHeader(name, value string) error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.metaMu.Lock()
	defer n.metaMu.Unlock()
	list, err := safe.SetHeader(n.myMeta.Headers, name, value)
	if err != nil {
		return err
	}
	return n.storeHeadersLocked(list)
}

// ClearHeaders removes all of your headers.
func (n *Node) ClearHeaders() error {
	if n.readOnly() {
		return ErrReadOnly
	}
	n.metaMu.Lock()
	defer n.metaMu.Unlock()
	return n.storeHeadersLocked(nil)
}

func (n *Node) storeHeadersLocked(list []Header) error {
	data, err := json.Marshal(list)
	if err != nil {
		return err
	}
	if _, err := n.DB.Exec("INSERT OR REPLACE INTO settings (key, value) VALUES ('headers', ?)", string(data)); err != nil {
		return err
	}
	n.myMeta.Headers = list
	return n.save()
}

// ContactHeaders returns the headers a contact last sent.
func (n *Node) ContactHeaders(contactID int64) ([]Header, error) {
	var data string
	err := n.DB.QueryRow("SELECT data FROM contact_headers WHERE contact_id = ?", contactID).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Header
	if err := json.Unmarshal([]byte(data), &list); err != nil {
		return nil, err
	}
	return safe.ReadHeaders(list), nil
}

func (n *Node) storeContactHeaders(contactID int64, list []Header) error {
	data, err := json.Marshal(safe.ReadHeaders(list))
	if err != nil {
		return err
	}
	_, err = n.DB.Exec("INSERT OR REPLACE INTO contact_headers (contact_id, data) VALUES (?, ?)", contactID, string(data))
	return err
}
