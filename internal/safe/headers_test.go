package safe

import (
	"fmt"
	"strings"
	"testing"
)

func TestReadHeadersLimits(t *testing.T) {
	var in []Header
	for i := 0; i < 1000; i++ {
		in = append(in, Header{fmt.Sprintf("h%d", i), "v"})
	}
	if got := ReadHeaders(in); len(got) != MaxHeaders || got[19].Name != "h19" {
		t.Fatal(len(got))
	}
	bad := []Header{
		{strings.Repeat("n", MaxHeaderName+1), "v"}, {"a b", "v"}, {"x", strings.Repeat("v", MaxHeaderValue+1)},
		{"y", "\x1b[2J"}, {"", "v"}, {"z", ""}, {"ok", "1"}, {"OK", "2"},
	}
	if got := ReadHeaders(bad); len(got) != 1 || got[0].Value != "1" {
		t.Fatal(got)
	}
}

func TestSetHeader(t *testing.T) {
	var list []Header
	var err error
	for i := 0; i < MaxHeaders; i++ {
		if list, err = SetHeader(list, fmt.Sprintf("h%d", i), "v"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := SetHeader(list, "extra", "v"); err == nil {
		t.Fatal("limit not applied")
	}
	if list, err = SetHeader(list, "H0", "new"); err != nil || len(list) != MaxHeaders || list[0].Value != "new" {
		t.Fatal(list, err)
	}
	if list, err = SetHeader(list, "h0", ""); err != nil || len(list) != MaxHeaders-1 {
		t.Fatal(list, err)
	}
	if _, err := SetHeader(list, "bad name", "v"); err == nil {
		t.Fatal("invalid name accepted")
	}
}

func FuzzReadHeaders(f *testing.F) {
	f.Add("Name", "value")
	f.Fuzz(func(t *testing.T, name, value string) {
		for _, h := range ReadHeaders([]Header{{name, value}}) {
			if CheckHeader(h) != nil {
				t.Fatalf("%q", h)
			}
		}
	})
}
