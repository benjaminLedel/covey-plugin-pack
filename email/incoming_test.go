package email

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

func TestJudge(t *testing.T) {
	cfg := Config{From: "ada@example.org", Password: "pw", Checks: checksMailcow}
	from := func(addr, head string, c Config) Incoming {
		in := Incoming{MessageSummary: MessageSummary{From: addr}}
		judge(c, []byte(head), &in)
		return in
	}
	if !from("ben@example.org", "", cfg).Verified {
		t.Error("a colleague on the same mailcow")
	}
	if from("ben@example.com", "", cfg).Verified || from("ben@example.org", "", Config{From: cfg.From}).Verified {
		t.Error("verified without anybody having checked")
	}
	if from("ben@example.com", "Authentication-Results: x; dmarc=pass\r\n", Config{From: cfg.From}).Verified {
		t.Error("a result counts from a server that is not known to write one")
	}
	id := newMessageID(cfg)
	if !from("eve@example.com", "References: <x@y>\r\n "+id+"\r\n", cfg).Answers {
		t.Error("an answer to our own mail")
	}
	other := cfg
	other.Password = "else"
	if from("eve@example.com", "In-Reply-To: "+newMessageID(other)+"\r\n", cfg).Answers {
		t.Error("an id somebody made up")
	}
	for _, h := range []string{"Auto-Submitted: auto-replied\r\n", "List-Id: <a.b>\r\n", "Precedence: bulk\r\n"} {
		if !from("eve@example.com", h, cfg).Automatic {
			t.Error(h)
		}
	}
	if from("eve@example.com", "Auto-Submitted: no\r\n", cfg).Automatic {
		t.Error("written by a person")
	}
}

func TestNewMail(t *testing.T) {
	cfg, put := mailbox(t)
	put("From: old@example.com\r\nSubject: Old\r\n\r\nx\r\n")
	list, cur, err := newMail(cfg, "")
	if err != nil || len(list) != 0 || cur == "" {
		t.Fatalf("what was there is not new: %v %q %v", list, cur, err)
	}
	if list, again, err := newMail(cfg, cur); err != nil || len(list) != 0 || again != cur {
		t.Fatalf("nothing came: %v %q %v", list, again, err)
	}
	put("From: " + cfg.From + "\r\nSubject: Own\r\n\r\nx\r\n")
	put("From: a@example.com\r\nSubject: One\r\n\r\nx\r\n")
	put("From: b@example.com\r\nSubject: Two\r\nIn-Reply-To: " + newMessageID(cfg) + "\r\n\r\nx\r\n")
	list, next, err := newMail(cfg, cur)
	if err != nil || len(list) != 2 || list[0].Subject != "One" || list[0].Answers || !list[1].Answers {
		t.Fatalf("%+v %v", list, err)
	}
	if list, _, err := newMail(cfg, next); err != nil || len(list) != 0 {
		t.Fatalf("told twice: %+v %v", list, err)
	}
	if list, c, err := newMail(cfg, "1:0"); err != nil || (!strings.HasPrefix(cur, "1:") && (len(list) != 0 || c != next)) {
		t.Fatalf("another numbering starts anew: %+v %q %v", list, c, err)
	}
}

func TestWaitFor(t *testing.T) {
	cfg, put := mailbox(t)
	got, err := waitFor(context.Background(), cfg, "example.com", 50*time.Millisecond)
	if err != nil || got.(map[string]any)["arrived"] != false {
		t.Fatalf("%v %v", got, err)
	}
	now := time.Now().Format(time.RFC1123Z)
	put("From: x@notexample.com\r\nDate: " + now + "\r\nSubject: No\r\n\r\n1\r\n")
	put("From: x@example.com\r\nDate: Mon, 02 Jan 2006 15:04:05 +0000\r\nSubject: Long ago\r\n\r\n2\r\n")
	put("From: login@id.example.com\r\nDate: " + now + "\r\nSubject: Code\r\n\r\nYour code is 4711.\r\n")
	got, err = waitFor(context.Background(), cfg, "Example.com", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := got.(map[string]any)["message"].(*Message)
	if m == nil || m.Subject != "Code" || !strings.Contains(m.Body, "4711") {
		t.Fatalf("%+v", got)
	}
}

func TestMailcow(t *testing.T) {
	boxes := map[string]map[string]any{"taken@agents.example.org": {"active": 1}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		say := func(typ string, msg ...string) {
			_ = json.NewEncoder(w).Encode([]map[string]any{{"type": typ, "msg": msg}})
		}
		switch path := strings.TrimPrefix(r.URL.Path, "/api/v1/"); {
		case path == "add/mailbox":
			addr := in["local_part"].(string) + "@" + in["domain"].(string)
			if in["password"] != in["password2"] || in["force_pw_update"] != 0.0 || in["domain"] != "agents.example.org" {
				say("danger", "domain_not_found")
				return
			}
			if boxes[addr] != nil {
				say("danger", "object_exists", addr)
				return
			}
			boxes[addr] = in
			say("success", "mailbox_added", addr)
		case path == "edit/mailbox":
			for _, i := range in["items"].([]any) {
				boxes[i.(string)]["active"] = in["attr"].(map[string]any)["active"]
			}
			say("success", "mailbox_modified")
		case strings.HasPrefix(path, "get/mailbox/"):
			if b := boxes[strings.TrimPrefix(path, "get/mailbox/")]; b != nil {
				_ = json.NewEncoder(w).Encode(b)
				return
			}
			_, _ = w.Write([]byte("{}"))
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	admin := target.Credential{BaseURL: "mail.example.org", Token: "key"}
	spec := target.ProvisionSpec{AgentSlug: "ada", AgentName: "Ada", Params: map[string]string{"domain": "agents.example.org", "api": srv.URL}}
	cred, info, err := System{}.Provision(ctx, admin, spec)
	if err != nil || info.ID != "ada@agents.example.org" {
		t.Fatalf("%+v %v", info, err)
	}
	cfg, err := ParseConfig(cred)
	if err != nil || cfg.From != info.ID || cfg.IMAPAddr != "mail.example.org:993" || cfg.SMTPAddr != "mail.example.org:587" || cfg.Checks != checksMailcow || len(cfg.Password) < 30 {
		t.Fatalf("%q %v", cred.BaseURL, err)
	}
	if err := (System{}).Deprovision(ctx, admin, spec, info.ID); err != nil || boxes[info.ID]["active"] != 0.0 {
		t.Fatalf("switched off, not deleted: %v %v", boxes[info.ID], err)
	}
	if err := (System{}).Deprovision(ctx, admin, spec, "gone@agents.example.org"); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*target.Credential, map[string]string){
		"exists on the":    func(_ *target.Credential, p map[string]string) { p["local"] = "taken" },
		"does not know":    func(_ *target.Credential, p map[string]string) { p["domain"] = "example.com" },
		"no domain":        func(_ *target.Credential, p map[string]string) { p["domain"] = "" },
		"refused the API":  func(a *target.Credential, _ map[string]string) { a.Token = "wrong" },
		"must be an https": func(_ *target.Credential, p map[string]string) { p["api"] = "http://mail.example.org" },
		"not a mail":       func(_ *target.Credential, p map[string]string) { p["local"] = "a b" },
	} {
		a, p := admin, map[string]string{"domain": "agents.example.org", "api": srv.URL}
		change(&a, p)
		_, _, err := System{}.Provision(ctx, a, target.ProvisionSpec{AgentSlug: "new", Params: p})
		if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "wrong") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// mailbox is an empty one, and a way to put mail into it.
func mailbox(t *testing.T) (Config, func(raw string)) {
	t.Helper()
	addr := newMemIMAP(t, testUser, "pw")
	cfg, err := ParseConfig(testCred(t, addr, "127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg, func(raw string) { appendMail(t, addr, testUser, "pw", raw, false) }
}
