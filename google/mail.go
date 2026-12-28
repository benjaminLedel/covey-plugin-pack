package google

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/benjaminLedel/covey-plugin-pack/internal/localfile"
	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

type header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type part struct {
	PartID   string   `json:"partId"`
	MimeType string   `json:"mimeType"`
	Filename string   `json:"filename"`
	Headers  []header `json:"headers"`
	Body     struct {
		AttachmentID string `json:"attachmentId"`
		Size         int64  `json:"size"`
		Data         string `json:"data"`
	} `json:"body"`
	Parts []part `json:"parts"`
}

type message struct {
	ID       string   `json:"id"`
	ThreadID string   `json:"threadId"`
	Labels   []string `json:"labelIds"`
	Snippet  string   `json:"snippet"`
	Payload  part     `json:"payload"`
}

func (m message) header(name string) string {
	for _, h := range m.Payload.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func (m message) row() map[string]any {
	unread := false
	for _, l := range m.Labels {
		unread = unread || l == "UNREAD"
	}
	return map[string]any{"id": m.ID, "thread_id": m.ThreadID, "subject": m.header("Subject"), "from": m.header("From"),
		"to": m.header("To"), "date": m.header("Date"), "read": !unread, "preview": html.UnescapeString(m.Snippet)}
}

func (c *Client) mailURL(path string) string { return c.gmail + "/gmail/v1/users/me/" + path }

func (c *Client) message(ctx context.Context, id, format string) (message, error) {
	var m message
	if strings.TrimSpace(id) == "" {
		return m, fmt.Errorf("id missing — list_mail names the messages")
	}
	q := url.Values{"format": {format}}
	if format == "metadata" {
		q["metadataHeaders"] = []string{"Subject", "From", "To", "Cc", "Date", "Reply-To", "Message-ID", "References"}
	}
	return m, c.do(ctx, http.MethodGet, c.mailURL("messages/"+url.PathEscape(id)+"?"+q.Encode()), nil, &m)
}

type label struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

func (c *Client) labels(ctx context.Context) ([]label, error) {
	var out struct {
		Labels []label `json:"labels"`
	}
	return out.Labels, c.do(ctx, http.MethodGet, c.mailURL("labels"), nil, &out)
}

// folders are what the agent calls them; Gmail has labels.
var folders = map[string]string{"inbox": "INBOX", "sent": "SENT", "sentitems": "SENT", "drafts": "DRAFT", "spam": "SPAM", "trash": "TRASH"}

func (c *Client) labelID(ctx context.Context, name string) (string, error) {
	if id := folders[strings.ToLower(strings.TrimSpace(name))]; id != "" {
		return id, nil
	}
	all, err := c.labels(ctx)
	if err != nil {
		return "", err
	}
	for _, l := range all {
		if strings.EqualFold(l.Name, strings.TrimSpace(name)) || l.ID == name {
			return l.ID, nil
		}
	}
	return "", fmt.Errorf("no folder or label %q — list_mail_folders names the ones there are", name)
}

func (c *Client) listMail(ctx context.Context, in params) (any, error) {
	if in.Limit <= 0 {
		in.Limit = 20
	}
	q := url.Values{"maxResults": {fmt.Sprint(min(in.Limit, 50))}}
	search := strings.TrimSpace(in.Search)
	switch folder := orDefault(in.Folder, "inbox"); strings.ToLower(folder) {
	case "all", "archive":
		if strings.EqualFold(folder, "archive") {
			search += " -in:inbox -in:sent -in:drafts"
		}
	default:
		id, err := c.labelID(ctx, folder)
		if err != nil {
			return nil, err
		}
		q.Add("labelIds", id)
	}
	if in.Unread {
		q.Add("labelIds", "UNREAD")
	}
	if search = strings.TrimSpace(search); search != "" {
		q.Set("q", search)
	}
	var list struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	if err := c.do(ctx, http.MethodGet, c.mailURL("messages?"+q.Encode()), nil, &list); err != nil {
		return nil, err
	}
	rows := make([]map[string]any, 0, len(list.Messages))
	for _, m := range list.Messages {
		full, err := c.message(ctx, m.ID, "metadata")
		if err != nil {
			return nil, err
		}
		rows = append(rows, full.row())
	}
	return map[string]any{"folder": orDefault(in.Folder, "inbox"), "messages": rows}, nil
}

func (c *Client) getMail(ctx context.Context, in params) (any, error) {
	m, err := c.message(ctx, in.ID, "full")
	if err != nil {
		return nil, err
	}
	out := m.row()
	out["cc"] = m.header("Cc")
	body := text(m.Payload, "text/plain")
	if strings.TrimSpace(body) == "" {
		body = plain(text(m.Payload, "text/html"))
	}
	if len(body) > maxBody {
		body = strings.ToValidUTF8(body[:maxBody], "") + "\n[…]"
	}
	out["body"] = body
	files := []map[string]any{}
	walk(m.Payload, func(p part) {
		if p.Filename != "" {
			// Gmail makes up a new attachment id each time; the part keeps its own.
			files = append(files, map[string]any{"attachment_id": p.PartID, "name": p.Filename, "content_type": p.MimeType, "bytes": p.Body.Size})
		}
	})
	if len(files) > 0 {
		out["attachments"] = files
	}
	return out, nil
}

const maxBody = 64 << 10

func walk(p part, f func(part)) {
	f(p)
	for _, sub := range p.Parts {
		walk(sub, f)
	}
}

func text(p part, kind string) string {
	var b strings.Builder
	walk(p, func(p part) {
		if p.Filename == "" && strings.EqualFold(p.MimeType, kind) {
			if data, err := decode(p.Body.Data); err == nil {
				b.WriteString(strings.ToValidUTF8(string(data), "\uFFFD"))
			}
		}
	})
	return b.String()
}

func decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

var (
	unseenRe = regexp.MustCompile(`(?is)<(script|style|head)\b.*?</(script|style|head)>|<!--.*?-->`)
	breakRe  = regexp.MustCompile(`(?i)<br\s*/?>|</(p|div|tr|li|h[1-6]|table)>`)
	tagRe    = regexp.MustCompile(`(?s)<[^>]*>`)
	blankRe  = regexp.MustCompile(`[ \t\x{00A0}]+`)
	linesRe  = regexp.MustCompile(`\n\s*\n\s*`)
)

func plain(h string) string {
	h = tagRe.ReplaceAllString(breakRe.ReplaceAllString(unseenRe.ReplaceAllString(h, ""), "\n"), "")
	return strings.TrimSpace(linesRe.ReplaceAllString(blankRe.ReplaceAllString(html.UnescapeString(h), " "), "\n\n"))
}

func (c *Client) getAttachment(ctx context.Context, in params) (any, error) {
	if in.AttachmentID == "" {
		return nil, fmt.Errorf("attachment_id missing — get_mail names the attachments")
	}
	m, err := c.message(ctx, in.ID, "full")
	if err != nil {
		return nil, err
	}
	var found *part
	walk(m.Payload, func(p part) {
		if p.PartID == in.AttachmentID && p.Filename != "" {
			found = &p
		}
	})
	if found == nil {
		return nil, fmt.Errorf("no attachment %q on this message", in.AttachmentID)
	}
	workdir := target.Workdir(ctx)
	if workdir == "" {
		return nil, fmt.Errorf("no sandbox working directory")
	}
	if found.Body.AttachmentID != "" {
		if err := c.do(ctx, http.MethodGet, c.mailURL("messages/"+url.PathEscape(in.ID)+"/attachments/"+url.PathEscape(found.Body.AttachmentID)), nil, &found.Body); err != nil {
			return nil, err
		}
	}
	data, err := decode(found.Body.Data)
	if err != nil {
		return nil, fmt.Errorf("attachment %q is not readable", found.Filename)
	}
	saved, err := target.StoreFile(workdir, "mail-attachments", found.Filename, data, found.MimeType)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": saved.Path, "name": saved.FileName, "content_type": saved.ContentType, "bytes": saved.Bytes,
		"hint": target.Hint(saved.Path, saved.ContentType)}, nil
}

// outgoing is a mail before it is written down.
type outgoing struct {
	To, Cc      []string
	Subject     string
	Body        string
	InReplyTo   string
	References  string
	Attachments []string
}

// maxAttached: Gmail takes the mail as one JSON value. Larger files go to
// Drive, and the mail carries the link.
const maxAttached = 3 << 20

func addresses(list []string) ([]*mail.Address, error) {
	var out []*mail.Address
	for _, s := range list {
		if strings.TrimSpace(s) == "" {
			continue
		}
		as, err := mail.ParseAddressList(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not a mail address", s)
		}
		out = append(out, as...)
	}
	return out, nil
}

func write(ctx context.Context, o outgoing) (string, error) {
	to, err := addresses(o.To)
	if err != nil {
		return "", err
	}
	cc, err := addresses(o.Cc)
	if err != nil {
		return "", err
	}
	line := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	var b bytes.Buffer
	head := func(name string, as []*mail.Address) {
		if len(as) == 0 {
			return
		}
		all := make([]string, len(as))
		for i, a := range as {
			all[i] = a.String()
		}
		fmt.Fprintf(&b, "%s: %s\r\n", name, strings.Join(all, ",\r\n "))
	}
	head("To", to)
	head("Cc", cc)
	fmt.Fprintf(&b, "Subject: %s\r\nMIME-Version: 1.0\r\n", mime.QEncoding.Encode("utf-8", line(o.Subject)))
	if o.InReplyTo != "" {
		fmt.Fprintf(&b, "In-Reply-To: %s\r\nReferences: %s\r\n", line(o.InReplyTo), strings.ReplaceAll(line(o.References+" "+o.InReplyTo), " ", "\r\n "))
	}
	body := func(w io.Writer) error {
		q := quotedprintable.NewWriter(w)
		if _, err := q.Write([]byte(o.Body)); err != nil {
			return err
		}
		return q.Close()
	}
	if len(o.Attachments) == 0 {
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		if err := body(&b); err != nil {
			return "", err
		}
		return base64.URLEncoding.EncodeToString(b.Bytes()), nil
	}
	mw := multipart.NewWriter(&b)
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%s\r\n\r\n", mw.Boundary())
	w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
	if err == nil {
		err = body(w)
	}
	if err != nil {
		return "", err
	}
	total := 0
	for _, p := range o.Attachments {
		local, err := localfile.Path(ctx, p)
		if err != nil {
			return "", err
		}
		data, err := os.ReadFile(local)
		if err != nil {
			return "", fmt.Errorf("attachment %q: %w", p, err)
		}
		if total += len(data); total > maxAttached {
			return "", fmt.Errorf("attachments over 3 MB together — put the file into Drive with upload_file and its link into the mail")
		}
		kind := orDefault(mime.TypeByExtension(strings.ToLower(filepath.Ext(local))), "application/octet-stream")
		w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {kind}, "Content-Transfer-Encoding": {"base64"},
			"Content-Disposition": {mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(local)})}})
		if err != nil {
			return "", err
		}
		enc := base64.StdEncoding.EncodeToString(data)
		for len(enc) > 0 {
			n := min(76, len(enc))
			fmt.Fprintf(w, "%s\r\n", enc[:n])
			enc = enc[n:]
		}
	}
	if err := mw.Close(); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b.Bytes()), nil
}

func (c *Client) sendMail(ctx context.Context, in params, draft bool) (any, error) {
	o := outgoing{To: in.toList(), Cc: in.Cc, Subject: in.Subject, Body: in.Body, Attachments: in.Attachments}
	if len(o.To) == 0 && !draft {
		return nil, fmt.Errorf("to missing")
	}
	raw, err := write(ctx, o)
	if err != nil {
		return nil, err
	}
	if draft {
		var d struct {
			ID string `json:"id"`
		}
		if err := c.do(ctx, http.MethodPost, c.mailURL("drafts"), map[string]any{"message": map[string]string{"raw": raw}}, &d); err != nil {
			return nil, err
		}
		return map[string]any{"draft_id": d.ID, "web_link": "https://mail.google.com/mail/#drafts", "hint": "It lies in their drafts; they check and send it."}, nil
	}
	if err := c.do(ctx, http.MethodPost, c.mailURL("messages/send"), map[string]string{"raw": raw}, nil); err != nil {
		return nil, err
	}
	return map[string]any{"sent": true, "to": o.To, "subject": o.Subject, "attachments": len(o.Attachments)}, nil
}

func (c *Client) reply(ctx context.Context, in params) (any, error) {
	if strings.TrimSpace(in.Body) == "" {
		return nil, fmt.Errorf("body missing")
	}
	m, err := c.message(ctx, in.ID, "metadata")
	if err != nil {
		return nil, err
	}
	o := outgoing{Subject: m.header("Subject"), Body: in.Body, Attachments: in.Attachments, InReplyTo: m.header("Message-ID"), References: m.header("References")}
	if !strings.HasPrefix(strings.ToLower(o.Subject), "re:") {
		o.Subject = "Re: " + o.Subject
	}
	from, err := addresses([]string{orDefault(m.header("Reply-To"), m.header("From"))})
	if err != nil {
		return nil, err
	}
	if len(from) == 1 && strings.EqualFold(from[0].Address, c.Address) { // their own mail: to whom it went
		if from, err = addresses([]string{m.header("To")}); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{strings.ToLower(c.Address): true}
	for _, a := range from {
		seen[strings.ToLower(a.Address)] = true
		o.To = append(o.To, a.String())
	}
	if in.ReplyAll {
		others, _ := addresses([]string{m.header("To"), m.header("Cc")})
		for _, a := range others {
			if k := strings.ToLower(a.Address); !seen[k] {
				seen[k] = true
				o.Cc = append(o.Cc, a.String())
			}
		}
	}
	raw, err := write(ctx, o)
	if err != nil {
		return nil, err
	}
	if err := c.do(ctx, http.MethodPost, c.mailURL("messages/send"), map[string]string{"raw": raw, "threadId": m.ThreadID}, nil); err != nil {
		return nil, err
	}
	return map[string]any{"replied": true, "to": o.To, "cc": o.Cc}, nil
}

func (c *Client) moveMail(ctx context.Context, in params) (any, error) {
	if in.ID == "" || strings.TrimSpace(in.Folder) == "" {
		return nil, fmt.Errorf("id and folder needed")
	}
	add, remove := []string{}, []string{"INBOX"}
	switch strings.ToLower(strings.TrimSpace(in.Folder)) {
	case "archive":
	case "trash":
		if err := c.do(ctx, http.MethodPost, c.mailURL("messages/"+url.PathEscape(in.ID)+"/trash"), nil, nil); err != nil {
			return nil, err
		}
		return map[string]any{"moved": true, "id": in.ID, "folder": "trash"}, nil
	case "sent", "sentitems", "drafts":
		return nil, fmt.Errorf("nothing can be moved to %s", in.Folder)
	default:
		id, err := c.labelID(ctx, in.Folder)
		if err != nil {
			return nil, err
		}
		add = append(add, id)
		if id == "INBOX" {
			remove = remove[:0]
		}
	}
	return map[string]any{"moved": true, "id": in.ID, "folder": in.Folder}, c.modify(ctx, in.ID, add, remove)
}

func (c *Client) modify(ctx context.Context, id string, add, remove []string) error {
	return c.do(ctx, http.MethodPost, c.mailURL("messages/"+url.PathEscape(id)+"/modify"), map[string]any{"addLabelIds": add, "removeLabelIds": remove}, nil)
}

func (c *Client) markRead(ctx context.Context, in params) (any, error) {
	if in.ID == "" {
		return nil, fmt.Errorf("id missing")
	}
	read := in.Read == nil || *in.Read
	add, remove := []string{}, []string{"UNREAD"}
	if !read {
		add, remove = remove, add
	}
	return map[string]any{"id": in.ID, "read": read}, c.modify(ctx, in.ID, add, remove)
}
