package policy

import "testing"

func FuzzParseHuJSON(f *testing.F) {
	seeds := []string{
		`{}`,
		`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`,
		`// comment\n{"groups":{"group:a":["group:a","u@example.com"],},"grants":[{"src":["group:a"],"dst":["tag:b"],"ip":["tcp:80-90","47:*","invalid"],"via":["tag:r"],"srcPosture":["posture:x"],},],}`,
		`{"acls":[{"src":["autogroup:shared"],"dst":["[fd7a:115c:a1e0::1]:443"],"proto":"sctp"}]}`,
		`{invalid`,
		`{"tagOwners":{"tag:a":["tag:b"],"tag:b":["tag:a"]}}`,
		`{"grants":[{"src":["tag:a"],"dst":["svc:api"],"ip":["99999","90-80"]}]}`,
	}
	for _, s := range seeds {
		f.Add(s)
	}

	peers := []PeerInput{
		{ID: "a", HostName: "a", TailscaleIP: "100.64.0.1", UserLogin: "u@example.com"},
		{ID: "b", HostName: "b", TailscaleIP: "100.64.0.2", Tags: []string{"tag:b"}},
	}
	f.Fuzz(func(t *testing.T, raw string) {
		p, err := ParseHuJSON(raw)
		if err != nil {
			return
		}
		_ = Evaluate(p, SourceLocalFile, peers, EvaluateOptions{})
	})
}
