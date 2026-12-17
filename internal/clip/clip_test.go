package clip

import "testing"

func TestSanitize(t *testing.T) {
	if got := Sanitize("a\r\nb\t\tc\x00d\u202ee"); got != "a b cde" {
		t.Fatalf("%q", got)
	}
	if got := Sanitize("п\u0430роль\n"); got != "пароль " {
		t.Fatalf("%q", got)
	}
}
