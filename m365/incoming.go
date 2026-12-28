package m365

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/benjaminLedel/covey-plugin-pack/internal/mailhead"
)

// What came in since the last look, in the words the email plugin uses too:
// the host asks with new_mail and decides whether the agent is woken, the agent
// waits for a code or a confirmation with wait_for_mail.

type incoming struct {
	ID      string `json:"id"`
	From    string `json:"from"`
	Subject string `json:"subject"`
	Date    string `json:"date"`
	// Verified: Exchange vouches that the mail comes from the domain in its
	// From line, or that a user of the organization sent it.
	Verified bool `json:"verified"`
	// Answers: it belongs to a conversation this mailbox wrote in.
	Answers   bool `json:"answers,omitempty"`
	Automatic bool `json:"automatic,omitempty"`
}

const maxIncoming = 50

// newMail lists what arrived after the cursor, oldest first. The cursor is the
// time of the last mail and the marks of those that arrived in that second,
// because Graph counts in whole ones.
func (c *Client) newMail(ctx context.Context, after string) ([]incoming, string, error) {
	at, rest, _ := strings.Cut(after, "|")
	if _, err := time.Parse(time.RFC3339, at); err != nil {
		return []incoming{}, time.Now().UTC().Truncate(time.Second).Format(time.RFC3339), nil
	}
	told := strings.Split(rest, ",")
	q := url.Values{"$top": {fmt.Sprint(maxIncoming)}, "$select": {listSelect}, "$orderby": {"receivedDateTime asc"},
		"$filter": {"receivedDateTime ge " + at}}
	var page struct {
		Value []Message `json:"value"`
	}
	if err := c.do(ctx, http.MethodGet, c.user()+"/mailFolders/inbox/messages?"+q.Encode(), nil, &page); err != nil {
		return nil, after, err
	}
	out := []incoming{}
	for _, m := range page.Value {
		mark := idMark(m.ID)
		if m.ReceivedDateTime == at && slices.Contains(told, mark) {
			continue
		}
		in, err := c.judge(ctx, m)
		if err != nil {
			return nil, after, err
		}
		if m.ReceivedDateTime != at {
			at, told = m.ReceivedDateTime, nil
		}
		told = append(told, mark)
		if !strings.EqualFold(in.From, c.Mailbox) {
			out = append(out, in)
		}
	}
	return out, at + "|" + strings.Trim(strings.Join(told, ","), ","), nil
}

func idMark(id string) string {
	s := sha256.Sum256([]byte(id))
	return hex.EncodeToString(s[:6])
}

func (c *Client) judge(ctx context.Context, m Message) (incoming, error) {
	in := incoming{ID: m.ID, Subject: m.Subject, Date: m.ReceivedDateTime}
	if m.From != nil {
		in.From = m.From.EmailAddress.Address
	}
	var full struct {
		Headers []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"internetMessageHeaders"`
	}
	err := c.do(ctx, http.MethodGet, c.user()+"/messages/"+url.PathEscape(m.ID)+"?$select=internetMessageHeaders", nil, &full)
	if err != nil {
		return in, err
	}
	h := textproto.MIMEHeader{}
	for _, x := range full.Headers {
		h.Add(x.Name, x.Value)
	}
	in.Automatic = in.From == "" || mailhead.Automatic(h)
	_, domain, _ := strings.Cut(in.From, "@")
	// Exchange removes the X-MS-Exchange-Organization headers of mail from
	// outside, so "Internal" is its own word.
	in.Verified = strings.EqualFold(h.Get("X-MS-Exchange-Organization-AuthAs"), "Internal") ||
		domain != "" && mailhead.VerifiedBy(h["Authentication-Results"], domain)
	if m.ConversationID != "" {
		q := url.Values{"$top": {"1"}, "$select": {"id"}, "$filter": {"conversationId eq '" + strings.ReplaceAll(m.ConversationID, "'", "''") + "'"}}
		var sent struct {
			Value []Message `json:"value"`
		}
		if err := c.do(ctx, http.MethodGet, c.user()+"/mailFolders/sentitems/messages?"+q.Encode(), nil, &sent); err != nil {
			return in, err
		}
		in.Answers = len(sent.Value) > 0
	}
	return in, nil
}

const (
	defaultWait = 60 * time.Second
	maxWait     = 100 * time.Second
	waitEvery   = 4 * time.Second
	waitBack    = 5 * time.Minute
)

// waitForMail waits until an unread mail from the given address or domain is
// there, and returns it with its text.
func (c *Client) waitForMail(ctx context.Context, from string, wait time.Duration) (any, error) {
	from = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(from), "@"))
	if from == "" {
		return nil, fmt.Errorf("from missing — the address or the domain the mail will come from, e.g. example.org")
	}
	if wait <= 0 {
		wait = defaultWait
	}
	since, end := time.Now().Add(-waitBack), time.Now().Add(min(wait, maxWait))
	for {
		list, err := c.ListMessages(ctx, "", true, "", 20)
		if err != nil {
			return nil, err
		}
		for _, m := range list {
			at, err := time.Parse(time.RFC3339, m.ReceivedDateTime)
			if m.From == nil || !mailhead.FromMatches(m.From.EmailAddress.Address, from) || err != nil || at.Before(since) {
				continue
			}
			full, err := c.GetMessage(ctx, m.ID)
			if err != nil {
				return nil, err
			}
			out := mailRow(full)
			if full.Body != nil {
				out["body"] = full.Body.Content
			}
			return map[string]any{"arrived": true, "message": out}, nil
		}
		if !time.Now().Add(waitEvery).Before(end) {
			return map[string]any{"arrived": false,
				"hint": "Nothing yet. Ask again, look at list_mail for a different sender, or end with status blocked and correlation_key \"mail:" + from + "\": you are woken when it comes."}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(waitEvery):
		}
	}
}
