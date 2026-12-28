package mailhead

import "testing"

func TestVerifiedBy(t *testing.T) {
	const own = "mx.example.net; dmarc=pass (policy=reject) header.from=example.org; spf=pass smtp.mailfrom=example.org"
	for name, c := range map[string]struct {
		results []string
		want    bool
	}{
		"nothing":                  {nil, false},
		"passed":                   {[]string{own}, true},
		"failed":                   {[]string{"mx.example.net; dmarc=fail header.from=example.org; spf=pass"}, false},
		"a forged pass on top":     {[]string{own, "mx.example.net; dmarc=none; spf=softfail"}, false},
		"a forged pass below":      {[]string{"mx.example.net; dmarc=reject", own}, false},
		"no policy but signed":     {[]string{"mx; dkim=pass header.d=mail.example.org header.s=a; dmarc=none"}, true},
		"signed by somebody else":  {[]string{"mx; dkim=pass header.d=example.com header.s=a; dmarc=none"}, false},
		"signature broken":         {[]string{"mx; dkim=fail header.d=example.org; dkim=pass header.d=example.com"}, false},
		"pass in a note":           {[]string{"mx; spf=fail (dmarc=pass) ; dmarc=quarantine"}, false},
		"pass in quotes":           {[]string{`mx; spf=fail reason="; dmarc=pass"`}, false},
		"best guess is not enough": {[]string{"mx; dmarc=bestguesspass action=none"}, false},
	} {
		if got := VerifiedBy(c.results, "example.org"); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
