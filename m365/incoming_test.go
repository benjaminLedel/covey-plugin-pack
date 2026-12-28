package m365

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

// tenant is a Graph double with users that can be created and one inbox.
type tenant struct {
	users   map[string]map[string]any
	licence bool // refused
	inbox   []map[string]any
	heads   map[string][]map[string]string
	sent    map[string]bool // conversations written in
}

const (
	userID = "11111111-2222-3333-4444-555555555555"
	skuID  = "aaaaaaaa-2222-3333-4444-555555555555"
)

func (f *tenant) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		say := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		var in map[string]any
		if strings.Contains(r.URL.Path, "/oauth2/") {
			say(map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		q, box := r.URL.Query(), "/v1.0/users/ada@example.org"
		switch p := r.URL.Path; {
		case r.Method == http.MethodPost && p == "/v1.0/users":
			for _, u := range f.users {
				if u["userPrincipalName"] == in["userPrincipalName"] {
					w.WriteHeader(http.StatusBadRequest)
					say(map[string]any{"error": map[string]string{"code": "Request_BadRequest", "message": "Another object with the same value for property userPrincipalName already exists."}})
					return
				}
			}
			f.users[userID] = in
			w.WriteHeader(http.StatusCreated)
			say(map[string]string{"id": userID})
		case p == "/v1.0/users/"+userID+"/assignLicense":
			if f.licence {
				w.WriteHeader(http.StatusBadRequest)
				say(map[string]any{"error": map[string]string{"code": "Request_BadRequest", "message": "no licences left"}})
				return
			}
			f.users[userID]["sku"] = in["addLicenses"]
			say(map[string]any{})
		case r.Method == http.MethodDelete:
			delete(f.users, strings.TrimPrefix(p, "/v1.0/users/"))
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPatch:
			u := f.users[strings.TrimPrefix(p, "/v1.0/users/")]
			if u == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			u["accountEnabled"] = in["accountEnabled"]
			w.WriteHeader(http.StatusNoContent)
		case p == box+"/mailFolders/inbox/messages":
			since, out := strings.TrimPrefix(q.Get("$filter"), "receivedDateTime ge "), []map[string]any{}
			for _, m := range f.inbox {
				if strings.Contains(since, " ") || m["receivedDateTime"].(string) >= since {
					out = append(out, m)
				}
			}
			say(map[string]any{"value": out})
		case p == box+"/mailFolders/sentitems/messages":
			out := []map[string]string{}
			if f.sent[strings.Trim(strings.TrimPrefix(q.Get("$filter"), "conversationId eq "), "'")] {
				out = append(out, map[string]string{"id": "s"})
			}
			say(map[string]any{"value": out})
		case strings.HasPrefix(p, box+"/messages/"):
			id := strings.TrimPrefix(p, box+"/messages/")
			for _, m := range f.inbox {
				if m["id"] == id {
					m["internetMessageHeaders"] = f.heads[id]
					m["body"] = map[string]string{"content": "Your code is 4711."}
					say(m)
				}
			}
		default:
			t.Errorf("unexpected %s %s", r.Method, p)
		}
	}))
	t.Cleanup(srv.Close)
	return " graph=" + srv.URL + " login=" + srv.URL
}

func (f *tenant) mail(id, from, at, conversation string, heads ...string) {
	f.inbox = append(f.inbox, map[string]any{"id": id, "subject": "S " + id, "receivedDateTime": at, "conversationId": conversation,
		"from": map[string]any{"emailAddress": map[string]string{"address": from}}})
	for i := 0; i+1 < len(heads); i += 2 {
		f.heads[id] = append(f.heads[id], map[string]string{"name": heads[i], "value": heads[i+1]})
	}
}

func TestProvisionUser(t *testing.T) {
	f := &tenant{users: map[string]map[string]any{}}
	ends := f.start(t)
	ctx := context.Background()
	admin := target.Credential{BaseURL: ends, Token: "t:setup:s"}
	params := func() map[string]string {
		return map[string]string{"domain": "example.org", "app": "t:mail:s", "licence": skuID, "country": "de"}
	}
	spec := target.ProvisionSpec{AgentSlug: "ada", AgentName: "Ada", Params: params()}
	cred, info, err := System{}.Provision(ctx, admin, spec)
	if err != nil || info.ID != userID || cred.Token != "t:mail:s" || !strings.HasPrefix(cred.BaseURL, "ada@example.org ") {
		t.Fatalf("%+v %+v %v", cred, info, err)
	}
	if u := f.users[userID]; u["department"] != "covey" || u["usageLocation"] != "DE" || u["sku"] == nil {
		t.Fatalf("%v", u)
	}
	if _, _, err := (System{}).Provision(ctx, admin, spec); err == nil || !strings.Contains(err.Error(), "exists in Microsoft 365 already") {
		t.Fatalf("%v", err)
	}
	if err := (System{}).Deprovision(ctx, admin, spec, userID); err != nil || f.users[userID]["accountEnabled"] != false {
		t.Fatalf("%v %v", f.users[userID], err)
	}
	delete(f.users, userID)
	if err := (System{}).Deprovision(ctx, admin, spec, userID); err != nil {
		t.Fatalf("gone is no error: %v", err)
	}
	f.licence = true
	if _, _, err := (System{}).Provision(ctx, admin, spec); err == nil || len(f.users) != 0 {
		t.Fatalf("a user without a licence stays behind: %v %v", f.users, err)
	}
	for missing, change := range map[string]func(map[string]string){
		"domain":      func(p map[string]string) { delete(p, "domain") },
		"_app":        func(p map[string]string) { delete(p, "app") },
		"of their":    func(p map[string]string) { p["app"] = "t:setup:s" },
		"skuId":       func(p map[string]string) { p["licence"] = "E3" },
		"two letters": func(p map[string]string) { p["country"] = "Germany" },
	} {
		p := params()
		change(p)
		if _, _, err := (System{}).Provision(ctx, admin, target.ProvisionSpec{AgentSlug: "x", Params: p}); err == nil || !strings.Contains(err.Error(), missing) {
			t.Errorf("%s: %v", missing, err)
		}
	}
}

func TestNewMail(t *testing.T) {
	f := &tenant{heads: map[string][]map[string]string{}, sent: map[string]bool{"c3": true}}
	cred := target.Credential{BaseURL: "ada@example.org" + f.start(t), Token: "static"}
	look := func(after string) ([]incoming, string) {
		t.Helper()
		got, err := System{}.Execute(context.Background(), "new_mail", json.RawMessage(`{"after":"`+after+`"}`), cred)
		if err != nil {
			t.Fatal(err)
		}
		m := got.(map[string]any)
		return m["messages"].([]incoming), m["cursor"].(string)
	}
	f.mail("0", "x@example.com", "2026-01-01T00:00:00Z", "")
	if list, cur := look(""); len(list) != 0 || cur == "" {
		t.Fatalf("what was there is not new: %v", list)
	}
	f.mail("1", "ben@example.org", "2026-02-01T00:00:00Z", "c1", "X-MS-Exchange-Organization-AuthAs", "Internal")
	f.mail("2", "eve@example.com", "2026-02-01T00:00:00Z", "c2", "Authentication-Results", "spf=fail; dmarc=fail action=none header.from=example.com", "List-Id", "<n>")
	list, cur := look("2026-01-15T00:00:00Z")
	if len(list) != 2 || !list[0].Verified || list[0].Answers || list[1].Verified || !list[1].Automatic {
		t.Fatalf("%+v", list)
	}
	f.mail("3", "eve@example.com", "2026-02-01T00:00:00Z", "c3", "Authentication-Results", "spf=pass; dmarc=pass action=none header.from=example.com")
	list, cur = look(cur)
	if len(list) != 1 || list[0].ID != "3" || !list[0].Answers || !list[0].Verified {
		t.Fatalf("in the same second: %+v", list)
	}
	if list, again := look(cur); len(list) != 0 || again != cur {
		t.Fatalf("told twice: %+v", list)
	}
}

func TestWaitForMail(t *testing.T) {
	f := &tenant{heads: map[string][]map[string]string{}}
	cred := target.Credential{BaseURL: "ada@example.org" + f.start(t), Token: "static"}
	f.mail("1", "login@id.example.com", time.Now().UTC().Format(time.RFC3339), "")
	got, err := System{}.Execute(context.Background(), "wait_for_mail", json.RawMessage(`{"from":"example.com","seconds":1}`), cred)
	if err != nil || got.(map[string]any)["arrived"] != true || !strings.Contains(got.(map[string]any)["message"].(map[string]any)["body"].(string), "4711") {
		t.Fatalf("%v %v", got, err)
	}
	got, err = System{}.Execute(context.Background(), "wait_for_mail", json.RawMessage(`{"from":"example.net","seconds":1}`), cred)
	if err != nil || got.(map[string]any)["arrived"] != false {
		t.Fatalf("%v %v", got, err)
	}
}
