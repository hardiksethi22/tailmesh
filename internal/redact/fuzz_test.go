package redact

import "testing"

func FuzzRedactText(f *testing.F) {
	seeds := []string{
		"",
		"alice@corp.com connected to box.myorg.ts.net via DERP(fra) from 10.20.30.40",
		"100.64.0.10 192.168.1.0/24 fd7a:115c:a1e0::1 2001:db8::99 8.8.8.8:41641",
		"http://internal.local:8080/secret?token=abc#frag",
		"127.0.0.1 999.999.999.999 10.255.0.1/24 203.0.113.5",
		"user@example.test node-01.example.ts.net DERP(derp-01)",
		"a@b.cd foo.ts.net DERP(nyc) ::1 [::1]:8080",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, input string) {
		r := New()
		first := r.RedactText(input)
		second := r.RedactText(first)
		if first != second {
			t.Fatalf("RedactText not idempotent:\ninput:  %q\nfirst:  %q\nsecond: %q", input, first, second)
		}
	})
}
