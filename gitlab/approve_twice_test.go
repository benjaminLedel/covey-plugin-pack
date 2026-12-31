package gitlab

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// GitLab says 401 to a second approval by the same user, and to one it does not
// permit. Neither is the token.
func TestApprovingAgainIsNoErrorAndNeverTheToken(t *testing.T) {
	approved, tokenOK := true, true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tokenOK && strings.HasSuffix(r.URL.Path, "/approvals") {
			if approved {
				_, _ = w.Write([]byte(`{"user_has_approved":true}`))
			} else {
				_, _ = w.Write([]byte(`{"user_has_approved":false}`))
			}
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"401 Unauthorized"}`))
	}))
	defer srv.Close()
	c := NewClient(srv.URL, "t")
	ctx := context.Background()

	if already, err := c.ApproveMR(ctx, 1, 2); err != nil || !already {
		t.Fatalf("an approval on record: already=%v err=%v", already, err)
	}

	refusal := func(err error) *APIError {
		t.Helper()
		var e *APIError
		if !errors.As(err, &e) {
			t.Fatalf("no APIError: %v", err)
		}
		return e
	}
	approved = false
	_, err := c.ApproveMR(ctx, 1, 2)
	if refusal(err).CredentialRejected() {
		t.Error("not permitted to approve is not a refused token")
	}
	tokenOK = false
	if _, err = c.GetMRApprovals(ctx, 1, 2); !refusal(err).CredentialRejected() {
		t.Error("a 401 anywhere else is a refused token")
	}
}
