package email

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/textproto"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/google/uuid"

	"github.com/benjaminLedel/covey-plugin-pack/internal/mailhead"
)

// What came in since the last look. The host asks with new_mail and decides by
// the answer whether the agent is woken; the agent waits for a code or a
// confirmation with wait_for.

// Incoming is one mail that arrived.
type Incoming struct {
	MessageSummary
	// Verified: the mail server vouches that the mail comes from the domain in
	// its From line. Only from a server that is known to check every mail.
	Verified bool `json:"verified"`
	// Answers: it answers a mail this mailbox sent.
	Answers bool `json:"answers,omitempty"`
	// Automatic: a newsletter, a delivery failure, an out-of-office notice.
	Automatic bool `json:"automatic,omitempty"`
}

// incomingHeaders are the header fields the judgement needs.
var incomingHeaders = []string{"Authentication-Results", "In-Reply-To", "References", "Auto-Submitted", "Precedence", "List-Id", "List-Unsubscribe"}

// maxIncoming bounds one look; the rest comes with the next.
const maxIncoming = 50

// newMail lists what arrived in the inbox after the cursor, oldest first, and
// the cursor for the next look. Without a cursor it only answers where to
// start: what lay there before is not new.
func newMail(cfg Config, after string) ([]Incoming, string, error) {
	out := []Incoming{}
	next := after
	err := withIMAP(cfg, func(c *imapclient.Client) error {
		box, err := c.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait()
		if err != nil {
			return fmt.Errorf("mailbox INBOX: %w", err)
		}
		validity, last, ok := parseCursor(after)
		if !ok || validity != box.UIDValidity {
			// A new start, also when the server numbered the mailbox anew.
			next = fmt.Sprintf("%d:%d", box.UIDValidity, uint32(box.UIDNext)-min(uint32(box.UIDNext), 1))
			return nil
		}
		set := imap.UIDSet{}
		set.AddRange(imap.UID(last+1), 0)
		found, err := c.UIDSearch(&imap.SearchCriteria{UID: []imap.UIDSet{set}}, nil).Wait()
		if err != nil {
			return err
		}
		// "n:*" always names the newest mail, also when it is older than n.
		uids := []imap.UID{}
		for _, u := range found.AllUIDs() {
			if uint32(u) > last {
				uids = append(uids, u)
			}
		}
		if len(uids) == 0 {
			return nil
		}
		sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
		if len(uids) > maxIncoming {
			uids = uids[:maxIncoming]
		}
		section := &imap.FetchItemBodySection{Specifier: imap.PartSpecifierHeader, HeaderFields: incomingHeaders, Peek: true}
		msgs, err := c.Fetch(imap.UIDSetNum(uids...), &imap.FetchOptions{
			Envelope: true, Flags: true, UID: true, BodySection: []*imap.FetchItemBodySection{section},
		}).Collect()
		if err != nil {
			return err
		}
		for _, m := range msgs {
			in := Incoming{MessageSummary: summarize(m, "INBOX")}
			if strings.EqualFold(in.From, cfg.From) || !senderInScope(in.From) {
				continue
			}
			var raw []byte
			if len(m.BodySection) > 0 {
				raw = m.BodySection[0].Bytes
			}
			judge(cfg, raw, &in)
			out = append(out, in)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
		next = fmt.Sprintf("%d:%d", validity, uint32(uids[len(uids)-1]))
		return nil
	})
	if err != nil {
		return nil, after, err
	}
	return out, next, nil
}

func parseCursor(s string) (validity, uid uint32, ok bool) {
	a, b, found := strings.Cut(s, ":")
	v, err1 := strconv.ParseUint(a, 10, 32)
	u, err2 := strconv.ParseUint(b, 10, 32)
	return uint32(v), uint32(u), found && err1 == nil && err2 == nil
}

// judge reads the header fields of one mail.
func judge(cfg Config, raw []byte, in *Incoming) {
	h, _ := textproto.NewReader(bufio.NewReader(bytes.NewReader(append(raw, "\r\n\r\n"...)))).ReadMIMEHeader()
	ids := strings.Join(append(append([]string{}, h["In-Reply-To"]...), h["References"]...), " ")
	in.Answers = isOwnID(cfg, ids)
	in.Automatic = in.From == "" || mailhead.Automatic(h)
	_, domain, _ := strings.Cut(in.From, "@")
	results := h["Authentication-Results"]
	switch {
	case cfg.Checks == checksNone || domain == "":
	case len(results) == 0:
		// mailcow writes its result into everything that comes from outside.
		// None there means one of its own users sent it, signed in.
		_, own, _ := strings.Cut(cfg.From, "@")
		in.Verified = cfg.Checks == checksMailcow && strings.EqualFold(domain, own)
	default:
		in.Verified = mailhead.VerifiedBy(results, domain)
	}
}

// newMessageID names a mail so that an answer to it can be told from one that
// only claims to be: the name carries a check value made with the password of
// the mailbox, which nobody else has. Nothing has to be remembered for it.
func newMessageID(cfg Config) string {
	id := uuid.NewString()
	_, domain, _ := strings.Cut(cfg.From, "@")
	return fmt.Sprintf("<%s.%s@%s>", id, idCheck(cfg, id), domain)
}

func idCheck(cfg Config, id string) string {
	m := hmac.New(sha256.New, []byte(cfg.Password))
	m.Write([]byte("message-id:" + strings.ToLower(cfg.From) + ":" + id))
	return hex.EncodeToString(m.Sum(nil))[:20]
}

var ownIDRe = regexp.MustCompile(`<([0-9a-f-]{36})\.([0-9a-f]{20})@`)

func isOwnID(cfg Config, ids string) bool {
	for _, m := range ownIDRe.FindAllStringSubmatch(ids, 100) {
		if hmac.Equal([]byte(m[2]), []byte(idCheck(cfg, m[1]))) {
			return true
		}
	}
	return false
}

const (
	defaultWait = 60 * time.Second
	maxWait     = 100 * time.Second
	waitEvery   = 4 * time.Second
	// waitBack: a code asked for a moment ago may have been faster than the
	// question for it.
	waitBack = 5 * time.Minute
)

// waitFor waits until a mail from the given address or domain is there, and
// returns it with its text.
func waitFor(ctx context.Context, cfg Config, from string, wait time.Duration) (any, error) {
	from = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(from), "@"))
	if from == "" {
		return nil, fmt.Errorf("from missing — the address or the domain the mail will come from, e.g. example.org")
	}
	if wait <= 0 {
		wait = defaultWait
	}
	ctx, cancel := context.WithTimeout(ctx, min(wait, maxWait))
	defer cancel()
	since := time.Now().Add(-waitBack)
	for {
		list, err := listMessages(cfg, "INBOX", true, 20)
		if err != nil {
			return nil, err
		}
		for _, m := range list {
			at, err := time.Parse(time.RFC3339, m.Date)
			if mailhead.FromMatches(m.From, from) && (err != nil || at.After(since)) {
				msg, err := getMessage(cfg, "INBOX", m.UID)
				if err != nil {
					return nil, err
				}
				return map[string]any{"arrived": true, "message": msg}, nil
			}
		}
		select {
		case <-ctx.Done():
			return map[string]any{"arrived": false,
				"hint": "Nothing yet. Ask again, look at list_unread for a different sender, or end with status blocked and correlation_key \"mail:" + from + "\": you are woken when it comes."}, nil
		case <-time.After(waitEvery):
		}
	}
}
