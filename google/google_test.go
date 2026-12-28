package google

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

type call struct{ method, path, query, body string }

// fake answers from a table "METHOD /path" and keeps what it was asked.
type fake struct {
	srv     *httptest.Server
	answers map[string]string
	calls   []call
	status  int
}

func start(t *testing.T, answers map[string]string) *fake {
	t.Helper()
	f := &fake{answers: answers}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.calls = append(f.calls, call{r.Method, r.URL.Path, r.URL.RawQuery, string(body)})
		if f.status != 0 {
			w.WriteHeader(f.status)
			fmt.Fprint(w, `{"error":{"message":"insufficient scopes"}}`)
			return
		}
		if r.URL.Query().Get("uploadType") == "resumable" {
			w.Header().Set("Location", f.srv.URL+"/upload/here")
			return
		}
		a, ok := f.answers[r.Method+" "+r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		io.WriteString(w, a)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) run(t *testing.T, ctx context.Context, name string, in any) (map[string]any, error) {
	t.Helper()
	raw, _ := json.Marshal(in)
	out, err := System{}.Execute(ctx, name, raw, target.Credential{BaseURL: "ada@example.org api=" + f.srv.URL, Token: "tok"})
	if err != nil {
		return nil, err
	}
	data, _ := json.Marshal(out)
	res := map[string]any{}
	if json.Unmarshal(data, &res) != nil {
		res["list"] = string(data)
	}
	return res, nil
}

func (f *fake) last() call { return f.calls[len(f.calls)-1] }

func b64(s string) string { return base64.URLEncoding.EncodeToString([]byte(s)) }

type obj = map[string]any

const msgs = "/gmail/v1/users/me/messages"

// sent takes the mail apart that was handed to Gmail.
func sent(t *testing.T, c call) (*mail.Message, obj) {
	t.Helper()
	var in obj
	if err := json.Unmarshal([]byte(c.body), &in); err != nil {
		t.Fatal(err)
	}
	m := in
	if d, ok := in["message"].(map[string]any); ok {
		m = d
	}
	raw, err := base64.URLEncoding.DecodeString(m["raw"].(string))
	if err != nil {
		t.Fatal(err)
	}
	out, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("%v in %s", err, raw)
	}
	return out, m
}

func TestReadingMail(t *testing.T) {
	ctx := target.WithWorkdir(context.Background(), t.TempDir())
	f := start(t, map[string]string{
		"GET " + msgs: `{"messages":[{"id":"m1"}]}`,
		"GET " + msgs + "/m1": `{"id":"m1","threadId":"t1","labelIds":["INBOX","UNREAD"],"snippet":"Tom &amp; Bo","payload":{"mimeType":"multipart/mixed",
			"headers":[{"name":"From","value":"Bo <bo@example.org>"},{"name":"subject","value":"Rechnung"}],"parts":[
			{"partId":"0","mimeType":"text/html","body":{"data":"` + b64("<style>x</style><p>Hallo&nbsp;Ada</p><p>Zahl <b>bitte</b></p>") + `"}},
			{"partId":"1","mimeType":"application/pdf","filename":"../r.pdf","body":{"attachmentId":"changes-each-time","size":3}}]}}`,
		"GET " + msgs + "/m1/attachments/changes-each-time": `{"size":3,"data":"` + b64("pdf") + `"}`,
	})
	list, err := f.run(t, ctx, "list_mail", obj{"unread": true, "search": "from:bo", "folder": "archive"})
	if err != nil {
		t.Fatal(err)
	}
	row := list["messages"].([]any)[0].(obj)
	if row["read"] != false || row["preview"] != "Tom & Bo" || row["subject"] != "Rechnung" {
		t.Fatalf("row: %v", row)
	}
	if q := f.calls[0].query; !strings.Contains(q, "from%3Abo+-in%3Ainbox") || !strings.Contains(q, "labelIds=UNREAD") {
		t.Fatalf("query: %s", q)
	}
	m, err := f.run(t, ctx, "get_mail", obj{"id": "m1"})
	if err != nil {
		t.Fatal(err)
	}
	if m["body"] != "Hallo Ada\nZahl bitte" {
		t.Fatalf("body: %q", m["body"])
	}
	att := m["attachments"].([]any)[0].(obj)
	got, err := f.run(t, ctx, "get_mail_attachment", obj{"id": "m1", "attachment_id": att["attachment_id"]})
	if err != nil {
		t.Fatal(err)
	}
	p := got["path"].(string)
	if !filepath.IsAbs(p) {
		p = filepath.Join(target.Workdir(ctx), p)
	}
	if data, err := os.ReadFile(p); err != nil || string(data) != "pdf" || !strings.HasPrefix(p, target.Workdir(ctx)) {
		t.Fatalf("attachment at %s: %q %v", p, data, err)
	}
	if _, err := f.run(t, ctx, "list_mail", obj{"folder": "nope"}); err == nil {
		t.Fatal("a folder that is not there is an error")
	}
}

func TestWritingMail(t *testing.T) {
	dir := t.TempDir()
	ctx := target.WithWorkdir(context.Background(), dir)
	if err := os.WriteFile(filepath.Join(dir, "plan ä.txt"), []byte("Plan"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := start(t, map[string]string{
		"POST " + msgs + "/send": `{"id":"new"}`, "POST /gmail/v1/users/me/drafts": `{"id":"d1"}`, "POST " + msgs + "/m1/modify": `{}`,
		"GET " + msgs + "/m1": `{"id":"m1","threadId":"t1","payload":{"headers":[{"name":"From","value":"Bo <bo@example.org>"},{"name":"To","value":"Ada <ada@example.org>, cy@example.org"},
			{"name":"Subject","value":"Frage"},{"name":"Message-ID","value":"<1@x>"},{"name":"References","value":"<0@x>"}]}}`,
	})
	if _, err := f.run(t, ctx, "send_mail", obj{"to": "Bo Müller <bo@example.org>", "subject": "Grüße\r\nBcc: evil@example.org", "body": "Schöne Grüße", "attachments": []string{"plan ä.txt"}}); err != nil {
		t.Fatal(err)
	}
	m, _ := sent(t, f.last())
	if m.Header.Get("Bcc") != "" {
		t.Fatal("a line break in the subject made a header")
	}
	if s, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); s != "Grüße Bcc: evil@example.org" {
		t.Fatalf("subject %q", s)
	}
	if to, err := m.Header.AddressList("To"); err != nil || to[0].Name != "Bo Müller" {
		t.Fatalf("to: %v %v", to, err)
	}
	_, ps, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	r := multipart.NewReader(m.Body, ps["boundary"])
	text, _ := r.NextPart()
	if body, _ := io.ReadAll(text); string(body) != "Schöne Grüße" {
		t.Fatalf("body %q", body)
	}
	if file, err := r.NextPart(); err != nil || file.FileName() != "plan ä.txt" {
		t.Fatalf("attachment: %v", err)
	}
	if _, err := f.run(t, ctx, "send_mail", obj{"to": "bo@example.org", "attachments": []string{"../secret"}}); err == nil {
		t.Fatal("a file outside the sandbox must not be attached")
	}

	if _, err := f.run(t, ctx, "reply_mail", obj{"id": "m1", "body": "Ja", "reply_all": true}); err != nil {
		t.Fatal(err)
	}
	m, raw := sent(t, f.last())
	if raw["threadId"] != "t1" || m.Header.Get("In-Reply-To") != "<1@x>" || m.Header.Get("References") != "<0@x> <1@x>" ||
		m.Header.Get("Subject") != "Re: Frage" || m.Header.Get("Cc") != "<cy@example.org>" || !strings.Contains(m.Header.Get("To"), "bo@example.org") {
		t.Fatalf("reply: %v %v", m.Header, raw["threadId"])
	}
	if d, err := f.run(t, ctx, "create_draft", obj{"subject": "Entwurf"}); err != nil || d["draft_id"] != "d1" {
		t.Fatalf("draft: %v %v", d, err)
	}
	if _, err := f.run(t, ctx, "move_mail", obj{"id": "m1", "folder": "archive"}); err != nil || f.last().body != `{"addLabelIds":[],"removeLabelIds":["INBOX"]}` {
		t.Fatalf("archive: %v %s", err, f.last().body)
	}
	if _, err := f.run(t, ctx, "mark_read", obj{"id": "m1", "read": false}); err != nil || f.last().body != `{"addLabelIds":["UNREAD"],"removeLabelIds":[]}` {
		t.Fatalf("unread: %v %s", err, f.last().body)
	}
}

func TestCalendar(t *testing.T) {
	ctx, ev := context.Background(), "/calendar/v3/calendars/primary/events"
	f := start(t, map[string]string{
		"GET " + ev:  `{"items":[{"id":"e1","summary":"Runde","start":{"dateTime":"2026-10-21T09:00:00+02:00"},"end":{}}]}`,
		"POST " + ev: `{"id":"e2","htmlLink":"l"}`, "PATCH " + ev + "/e1": `{}`,
		"GET " + ev + "/e1":          `{"id":"e1","attendees":[{"email":"bo@example.org","responseStatus":"accepted"},{"email":"ADA@example.org","responseStatus":"needsAction"}]}`,
		"POST /calendar/v3/freeBusy": `{"calendars":{"primary":{"busy":[{"start":"a","end":"b"}]}}}`,
	})
	if out, err := f.run(t, ctx, "list_events", obj{"from": "2026-10-21", "until": "2026-10-22", "timezone": "Europe/Berlin"}); err != nil || len(out["events"].([]any)) != 1 {
		t.Fatalf("events: %v %v", out, err)
	}
	if q := f.last().query; !strings.Contains(q, "timeMin=2026-10-21T00%3A00%3A00%2B02%3A00") {
		t.Fatalf("the day begins in their zone: %s", q)
	}
	if _, err := f.run(t, ctx, "list_events", obj{"from": "morgen", "until": "2026-10-22"}); err == nil {
		t.Fatal("no time is an error")
	}
	if _, err := f.run(t, ctx, "create_event", obj{"subject": "Frei", "start": "2026-10-21", "end": "2026-10-22", "attendees": []string{"bo@example.org"}, "online": true}); err != nil {
		t.Fatal(err)
	}
	if c := f.last(); !strings.Contains(c.body, `"start":{"date":"2026-10-21"}`) || !strings.Contains(c.body, "hangoutsMeet") || !strings.Contains(c.query, "sendUpdates=all") {
		t.Fatalf("create: %+v", c)
	}
	if _, err := f.run(t, ctx, "respond_event", obj{"id": "e1", "response": "decline", "comment": "krank"}); err != nil {
		t.Fatal(err)
	}
	if b := f.last().body; !strings.Contains(b, `"bo@example.org","responseStatus":"accepted"`) || !strings.Contains(b, `"responseStatus":"declined","comment":"krank"`) {
		t.Fatalf("respond keeps the others: %s", b)
	}
	if out, err := f.run(t, ctx, "free_busy", obj{"from": "2026-10-21", "until": "2026-10-22"}); err != nil || out["primary"] == nil {
		t.Fatalf("busy: %v %v", out, err)
	}
}

func TestDrive(t *testing.T) {
	dir := t.TempDir()
	ctx, fs := target.WithWorkdir(context.Background(), dir), "/drive/v3/files"
	f := start(t, map[string]string{
		"GET " + fs:                           `{"files":[{"id":"f1","name":"Ordner","mimeType":"application/vnd.google-apps.folder"}],"nextPageToken":"x"}`,
		"GET " + fs + "/doc1234567890":        `{"id":"doc1234567890","name":"Angebot","mimeType":"application/vnd.google-apps.document"}`,
		"GET " + fs + "/doc1234567890/export": "Guten Tag",
		"PUT /upload/here":                    `{"id":"f9","name":"a.txt","size":"4"}`,
	})
	if out, err := f.run(t, ctx, "search_files", obj{"query": "O'Neil \\"}); err != nil || out["truncated"] != true {
		t.Fatalf("search: %v %v", out, err)
	}
	if q := f.last().query; !strings.Contains(q, "%27O%5C%27Neil+%5C%5C%27") || !strings.Contains(q, "trashed+%3D+false") {
		t.Fatalf("a quote in the words must not end them: %s", q)
	}
	if out, err := f.run(t, ctx, "open_link", obj{"url": "https://docs.google.com/document/d/doc1234567890/edit"}); err != nil || out["id"] != "doc1234567890" {
		t.Fatalf("link: %v %v", out, err)
	}
	if _, err := f.run(t, ctx, "open_link", obj{"url": "https://example.org/d/doc1234567890"}); err == nil {
		t.Fatal("a link elsewhere is refused")
	}
	if out, err := f.run(t, ctx, "read_file", obj{"id": "doc1234567890"}); err != nil || out["content"] != "Guten Tag" {
		t.Fatalf("read: %v %v", out, err)
	}
	if out, err := f.run(t, ctx, "download_file", obj{"id": "doc1234567890"}); err != nil || !strings.HasSuffix(out["path"].(string), "Angebot.docx") {
		t.Fatalf("download: %v %v", out, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("Text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := f.run(t, ctx, "upload_file", obj{"from": "a.txt"}); err != nil || out["id"] != "f9" || f.last().body != "Text" {
		t.Fatalf("upload: %v %v", out, err)
	}
	if c := f.calls[len(f.calls)-2]; c.method != "POST" || c.body != `{"name":"a.txt","parents":["root"]}` {
		t.Fatalf("a new file: %+v", c)
	}
	if _, err := f.run(t, ctx, "write_file", obj{"id": "f9", "content": "neu"}); err != nil {
		t.Fatal(err)
	}
	if c := f.calls[len(f.calls)-2]; c.method != "PATCH" || c.path != "/upload/drive/v3/files/f9" || c.body != `{}` {
		t.Fatalf("replacing: %+v", c)
	}
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	f := start(t, nil)
	f.status = http.StatusForbidden
	if _, err := f.run(t, ctx, "list_events", obj{"from": "2026-10-21", "until": "2026-10-22"}); err == nil || !strings.Contains(err.Error(), "calendar:read") {
		t.Fatalf("the missing permission is named: %v", err)
	}
	f.status = http.StatusUnauthorized
	_, err := f.run(t, ctx, "list_mail", obj{})
	var rejected *target.CredentialRejectedError
	if !errors.As(err, &rejected) {
		t.Fatalf("a refused sign-in is told apart: %v", err)
	}
	if _, err := (System{}).Execute(ctx, "list_mail", nil, target.Credential{}); err == nil {
		t.Fatal("nothing without a credential")
	}
	for name, a := range actions {
		if a.scope == "" || (System{}).ActionScope(name) != a.scope || !strings.Contains((System{}).PromptDocForScopes([]string{a.scope}), name) {
			t.Errorf("%s: scope %q is not described", name, a.scope)
		}
	}
	if doc := (System{}).PromptDocForScopes([]string{"mail:read"}); strings.Contains(doc, "send_mail") || strings.Contains(doc, "list_events") {
		t.Error("what was not allowed is not offered")
	}
}
