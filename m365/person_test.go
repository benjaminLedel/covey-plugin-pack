package m365

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// The account of a person: their token reaches "me" and nothing else, and only
// what they allowed is offered.
func TestPersonsAccount(t *testing.T) {
	var asked []string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path+" "+r.Header.Get("Authorization"))
		w.WriteHeader(status)
		io.WriteString(w, `{"value":[],"error":{"code":"ErrorAccessDenied","message":"no"}}`)
	}))
	defer srv.Close()
	run := func(name string, cred target.Credential) error {
		cred.BaseURL = "ada@example.org graph=" + srv.URL
		_, err := Person{}.Execute(context.Background(), name, json.RawMessage(`{}`), cred)
		return err
	}
	own := target.Credential{Token: "EwB-token"}
	if err := run("list_mail", own); err != nil || asked[0] != "/v1.0/me/mailFolders/inbox/messages Bearer EwB-token" {
		t.Fatalf("%v %v", asked, err)
	}
	if err := run("list_mail", target.Credential{Token: "tenant:client:secret"}); err == nil {
		t.Fatal("an app registration is not a person")
	}
	if err := run("list_sites", own); err == nil {
		t.Fatal("what is not named here does not exist for a person")
	}
	status = http.StatusForbidden
	if err := run("list_files", own); err == nil || !strings.Contains(err.Error(), "files:read") || strings.Contains(err.Error(), "app registration") {
		t.Fatalf("%v", err)
	}
	status = http.StatusUnauthorized
	if err := run("list_mail", own); !target.IsCredentialRejected(err) {
		t.Fatalf("%v", err)
	}
	for name, need := range needs {
		if actions[name] == nil {
			t.Errorf("%s does not exist", name)
		}
		if name != "wait_for_mail" && !strings.Contains(Person{}.PromptDocForScopes([]string{need}), name) {
			t.Errorf("%s is not described with %s", name, need)
		}
	}
}
