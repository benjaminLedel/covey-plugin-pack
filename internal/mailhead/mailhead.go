// Package mailhead reads from the header of a mail what the mail plugins need
// to know about where it comes from.
package mailhead

import (
	"net/textproto"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var (
	dmarcRe = regexp.MustCompile(`(?i)(?:^|[;\s])dmarc=([a-z]+)`)
	dkimRe  = regexp.MustCompile(`(?i)(?:^|[;\s])dkim=pass\b[^;]*?\bheader\.[di]=@?([a-z0-9.-]+)`)
	noteRe  = regexp.MustCompile(`\([^()]*\)|"[^"]*"`)
)

// VerifiedBy reports whether the Authentication-Results of a mail say that it
// comes from domain. A sender can add such a header too, and which place the
// server puts its own in differs; but the server's is always among them, so a
// mail counts only when every single one agrees.
func VerifiedBy(results []string, domain string) bool {
	for _, r := range results {
		r = noteRe.ReplaceAllString(r, "")
		if m := dmarcRe.FindStringSubmatch(r); m != nil && !strings.EqualFold(m[1], "none") {
			if !strings.EqualFold(m[1], "pass") {
				return false
			}
			continue
		}
		ok := false
		for _, m := range dkimRe.FindAllStringSubmatch(r, -1) {
			ok = ok || sameOrg(m[1], domain)
		}
		if !ok {
			return false
		}
	}
	return len(results) > 0
}

func sameOrg(a, b string) bool {
	a, b = strings.ToLower(strings.Trim(a, ".")), strings.ToLower(strings.Trim(b, "."))
	if a == b {
		return true
	}
	x, err1 := publicsuffix.EffectiveTLDPlusOne(a)
	y, err2 := publicsuffix.EffectiveTLDPlusOne(b)
	return err1 == nil && err2 == nil && x == y
}

// Automatic: a newsletter, a delivery failure, an out-of-office notice — nobody
// sat down and wrote it.
func Automatic(h textproto.MIMEHeader) bool {
	auto := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted")))
	bulk := strings.ToLower(strings.TrimSpace(h.Get("Precedence")))
	return (auto != "" && auto != "no") || bulk == "bulk" || bulk == "list" || bulk == "junk" ||
		h.Get("List-Id") != "" || h.Get("List-Unsubscribe") != ""
}

// FromMatches: want is an address, or a domain with everything below it.
func FromMatches(from, want string) bool {
	from, want = strings.ToLower(from), strings.ToLower(want)
	if strings.Contains(want, "@") {
		return from == want
	}
	_, domain, _ := strings.Cut(from, "@")
	return domain == want || strings.HasSuffix(domain, "."+want)
}
