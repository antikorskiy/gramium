package tunnel

import "testing"

func FuzzParseChain(f *testing.F) {
	f.Add("obfs://1.2.3.4:443?k=AAAA")
	f.Add("ws://host:443/p?k=AAAA&sni=x&fp=BBBB obfs://5.6.7.8:1?k=CCCC")
	f.Fuzz(func(t *testing.T, s string) {
		hops, err := ParseChain(s)
		if err != nil {
			return
		}
		if len(hops) == 0 || len(hops) > 5 {
			t.Fatal("bad hop count", len(hops))
		}
		for _, h := range hops {
			back, err := ParseHop(h.Line())
			if err != nil || back.Addr != h.Addr || back.Transport != h.Transport {
				t.Fatalf("round trip %q: %v", h.Line(), err)
			}
		}
		Redact(s)
	})
}
