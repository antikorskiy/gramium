package core

import "testing"

func TestIDForms(t *testing.T) {
	n := startNode(t, createDB(t, "alice"), nil)
	id := n.PeerID.String()
	plain, packed, err := IDForms(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{id, plain, packed, "gramium:" + id, "gramium:" + packed} {
		if got := trimGramiumPrefix(form); got != id {
			t.Fatal(form, got)
		}
	}
	if got := trimGramiumPrefix("bob"); got != "bob" {
		t.Fatal(got)
	}
}
