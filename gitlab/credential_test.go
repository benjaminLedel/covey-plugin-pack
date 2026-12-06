package gitlab

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// fakeTokens is a GitLab double for the token endpoints: it records what was
// asked and answers like the real API.
type fakeTokens struct {
	mu       sync.Mutex
	requests []string
	bodies   []map[string]any
	reject   func(body map[string]any) bool // POST answered 400
	gone     bool                           // DELETE answered 404
}

func (f *fakeTokens) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.EscapedPath()+" "+r.Header.Get("PRIVATE-TOKEN"))
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.bodies = append(f.bodies, body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v4/user":
			_, _ = w.Write([]byte(`{"username":"group_1_bot","name":"covey-ada"}`))
		case r.Method == "GET" && r.URL.Path == "/api/v4/personal_access_tokens/self":
			_, _ = w.Write([]byte(`{"id":7,"name":"covey-ada","scopes":["api"],"expires_at":"2027-06-01","active":true}`))
		case r.Method == "POST" && r.URL.Path == "/api/v4/personal_access_tokens/self/rotate":
			_, _ = w.Write([]byte(`{"id":8,"name":"covey-ada","scopes":["api"],"token":"glpat-next","expires_at":"2027-12-01","active":true}`))
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/api/v4/personal_access_tokens/"):
			_, _ = w.Write([]byte(`{"id":7,"active":false,"revoked":true}`))
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/access_tokens"):
			if f.reject != nil && f.reject(body) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"scopes does not have a valid value"}`))
				return
			}
			scopes, _ := json.Marshal(body["scopes"])
			_, _ = w.Write([]byte(`{"id":42,"name":"` + body["name"].(string) + `","token":"glpat-new","scopes":` + string(scopes) + `,"expires_at":"2027-06-01","active":true}`))
		case r.Method == "DELETE" && strings.Contains(r.URL.Path, "/access_tokens/"):
			if f.gone {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"404 Not Found"}`))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestProvisionCreatesAGroupAccessTokenNamedForTheAgent(t *testing.T) {
	f := &fakeTokens{}
	srv := f.server(t)
	p, ok := target.Provisions(System{})
	if !ok {
		t.Fatal("gitlab provisions")
	}
	cred, info, err := p.Provision(context.Background(),
		target.Credential{BaseURL: srv.URL, Token: "admin"},
		target.ProvisionSpec{AgentSlug: "ada", AgentName: "Ada", Scopes: []string{"read", "write", "merge"},
			Params: map[string]string{"group": "acme/agents"}})
	if err != nil {
		t.Fatal(err)
	}
	if cred.Token != "glpat-new" || cred.BaseURL != srv.URL {
		t.Fatalf("credential = %+v", cred)
	}
	if info.ID != "42" || !info.Rotatable || info.ExpiresAt == nil || info.ExpiresAt.Format("2006-01-02") != "2027-06-01" {
		t.Fatalf("info = %+v", info)
	}
	if got := f.requests[0]; got != "POST /api/v4/groups/acme%2Fagents/access_tokens admin" {
		t.Fatalf("request = %q", got)
	}
	body := f.bodies[0]
	if body["name"] != "covey-ada" || body["access_level"] != float64(30) {
		t.Fatalf("body = %v", body)
	}
	if s, _ := json.Marshal(body["scopes"]); string(s) != `["api"]` {
		t.Fatalf("scopes = %s", s)
	}
	exp, err := time.Parse("2006-01-02", body["expires_at"].(string))
	if err != nil || exp.After(time.Now().Add(366*24*time.Hour)) {
		t.Fatalf("expires_at = %v (%v)", body["expires_at"], err)
	}
}

func TestGrantNeverExceedsDeveloper(t *testing.T) {
	cases := []struct {
		scopes []string
		level  int
		token  string
	}{
		{[]string{"read"}, 20, "read_api,read_repository,self_rotate"},
		{[]string{"read", "merge"}, 20, "read_api,read_repository,self_rotate"},
		{[]string{"comment"}, 30, "api"},
		{[]string{"write"}, 30, "api"},
		{nil, 30, "api"}, // no scope = the whole system, still Developer
		{[]string{"read", "write", "comment", "merge"}, 30, "api"},
	}
	for _, c := range cases {
		level, scopes := grantFor(c.scopes)
		if level != c.level || strings.Join(scopes, ",") != c.token {
			t.Errorf("grantFor(%v) = %d %v, want %d %s", c.scopes, level, scopes, c.level, c.token)
		}
	}
}

func TestProvisionFallsBackWithoutSelfRotateOnOlderInstances(t *testing.T) {
	f := &fakeTokens{reject: func(b map[string]any) bool {
		s, _ := json.Marshal(b["scopes"])
		return strings.Contains(string(s), "self_rotate")
	}}
	srv := f.server(t)
	_, info, err := System{}.Provision(context.Background(), target.Credential{BaseURL: srv.URL, Token: "admin"},
		target.ProvisionSpec{AgentSlug: "ada", Scopes: []string{"read"}, Params: map[string]string{"group": "7"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.requests) != 2 || info.Rotatable {
		t.Fatalf("requests = %v, info = %+v", f.requests, info)
	}
	if f.bodies[1]["access_level"] != float64(20) {
		t.Fatalf("level = %v", f.bodies[1]["access_level"])
	}
}

func TestProvisionWithoutGroupFailsClearly(t *testing.T) {
	_, _, err := System{}.Provision(context.Background(), target.Credential{BaseURL: "http://unused", Token: "admin"},
		target.ProvisionSpec{AgentSlug: "ada"})
	if err == nil || !strings.Contains(err.Error(), "gitlab_provisioner_group") {
		t.Fatalf("err = %v", err)
	}
}

func TestDeprovisionDeletesTheGroupTokenAndToleratesItsAbsence(t *testing.T) {
	f := &fakeTokens{}
	srv := f.server(t)
	spec := target.ProvisionSpec{AgentSlug: "ada", Params: map[string]string{"group": "acme/agents"}}
	admin := target.Credential{BaseURL: srv.URL, Token: "admin"}
	if err := (System{}).Deprovision(context.Background(), admin, spec, "42"); err != nil {
		t.Fatal(err)
	}
	if got := f.requests[0]; got != "DELETE /api/v4/groups/acme%2Fagents/access_tokens/42 admin" {
		t.Fatalf("request = %q", got)
	}
	f.gone = true
	if err := (System{}).Deprovision(context.Background(), admin, spec, "42"); err != nil {
		t.Fatalf("an already deleted token is not an error: %v", err)
	}
	if err := (System{}).Deprovision(context.Background(), admin, spec, "../x"); err == nil {
		t.Fatal("a non-numeric id must be refused")
	}
}

func TestInspectReadsTheTokensOwnLifetime(t *testing.T) {
	srv := (&fakeTokens{}).server(t)
	i, ok := target.Inspects(System{})
	if !ok {
		t.Fatal("gitlab inspects")
	}
	info, err := i.Inspect(context.Background(), target.Credential{BaseURL: srv.URL, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != "7" || !info.Rotatable || info.ExpiresAt == nil || info.Identity == "" {
		t.Fatalf("info = %+v", info)
	}
}

func TestRotateReturnsTheSuccessorAndRevokeAcceptsTheRevokedOld(t *testing.T) {
	f := &fakeTokens{}
	srv := f.server(t)
	r, ok := target.Rotates(System{})
	if !ok {
		t.Fatal("gitlab rotates")
	}
	next, info, err := r.Rotate(context.Background(), target.Credential{BaseURL: srv.URL, Token: "old"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Token != "glpat-next" || info.ID != "8" || !info.Rotatable {
		t.Fatalf("next = %+v info = %+v", next, info)
	}
	if err := r.Revoke(context.Background(), next, "7"); err != nil {
		t.Fatal(err)
	}
	for _, req := range f.requests {
		if strings.HasPrefix(req, "DELETE") {
			t.Fatalf("an already revoked token must not be deleted again: %v", f.requests)
		}
	}
}
