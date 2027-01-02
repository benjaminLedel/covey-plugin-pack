package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

func TestWritesWorkSignature(t *testing.T) {
	sys := System{}
	for _, action := range []string{"comment", "comment_pr", "approve_pr", "request_changes", "commit", "escalate", "set_state", "assign", "request_review", "create_issue", "create_pull_request"} {
		if !sys.WritesWorkSignature(sys.ActionSubject(action, nil)) {
			t.Errorf("%s can change a thread or its membership", action)
		}
	}
	for _, subject := range []string{"github:list_pr_comments", "github:list_issues", "github:get_pull_request", "github:checkout", "github:rerun_failed_jobs", "gitlab:comment_mr"} {
		if sys.WritesWorkSignature(subject) {
			t.Errorf("%s should leave GitHub signatures alone", subject)
		}
	}
}

// The agent replies to comment 900. A review, a diff comment and a regular
// comment all arrive during the request. The bot's reply happens to be last.
func TestSignedPullAcrossRun(t *testing.T) {
	t.Setenv("COVEY_GITHUB_INTAKE_REPOS", "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/user":
			w.Write([]byte(`{"login":"Agent"}`))
		case "/api/v3/search/issues":
			w.Write([]byte(`{"items":[{"number":4,"html_url":"https://github.com/acme/app/pull/4"}]}`))
		case "/api/v3/repos/acme/app/pulls/4":
			w.Write([]byte(`{"number":4,"head":{"sha":"bbbbbbbbbbbbbbbb"}}`))
		case "/api/v3/repos/acme/app/issues/4/comments":
			w.Write([]byte(`[{"id":900,"user":{"login":"ada"}},{"id":901,"user":{"login":"ada"}},
				{"id":902,"user":{"login":"agent"},"created_at":"2026-01-02T00:00:00Z"}]`))
		case "/api/v3/repos/acme/app/pulls/4/reviews":
			w.Write([]byte(`[{"id":3,"state":"APPROVED","user":{"login":"ada"}}]`))
		case "/api/v3/repos/acme/app/pulls/4/comments":
			w.Write([]byte(`[{"id":5,"user":{"login":"ada"}}]`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	cred := target.Credential{BaseURL: srv.URL + "/api/v3", Token: "test"}
	const fired = "pull:acme/app#4@900+aaaaaaaaaaaa"
	const now = "pull:acme/app#4@902:3:5+bbbbbbbbbbbb"
	sys := System{}
	if has, sig, err := sys.HasWorkSignedSince(ctx, cred, "pr", fired); err != nil || !has || sig != fired {
		t.Fatalf("post-run check must keep the original version: %t %q %v", has, sig, err)
	}
	if has, sig, err := sys.HasWorkSignedForPoll(ctx, cred, "pr", fired); err != nil || !has || sig != now {
		t.Fatalf("poll must include the crossed reply: %t %q %v", has, sig, err)
	}
	if has, sig, err := sys.HasWorkSignedForPoll(ctx, cred, "pr", now); err != nil || has || sig != "" {
		t.Fatalf("already dispatched: %t %q %v", has, sig, err)
	}
}

func TestSignedThreadAttributesEachStream(t *testing.T) {
	const key = "pull:acme/app#4"
	const version = "900:2:4+old"
	ada, bot := User{Login: "ada"}, User{Login: "agent"}
	for _, tc := range []struct {
		name    string
		comment Comment
		want    string
	}{
		{"conversation", Comment{ID: 901, User: ada}, version},
		{"submitted review", Comment{Kind: "review", ID: 3, User: ada}, version},
		{"line comment", Comment{Kind: "review_comment", ID: 5, User: ada}, version},
		{"unidentified author", Comment{ID: 901}, version},
		{"own reply", Comment{ID: 901, User: bot}, "901:2:4+new"},
		{"own review", Comment{Kind: "review", ID: 3, User: bot}, "900:3:4+new"},
		{"own line", Comment{Kind: "review_comment", ID: 5, User: bot}, "900:2:5+new"},
		{"push only", Comment{ID: 900, User: ada}, "900:2:4+new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			comments := []Comment{{ID: 900, User: ada}, {Kind: "review", ID: 2, User: ada}, {Kind: "review_comment", ID: 4, User: ada}, tc.comment}
			check := workCheck{fired: firedVersions(key + "@" + version), afterRun: true}
			got := check.addThread(nil, key, comments, "new", "AGENT", true)
			if workSig(got) != key+"@"+tc.want {
				t.Fatalf("got %v, want version %s", got, tc.want)
			}
		})
	}
}

func TestSignedThreadScopedToFiredItem(t *testing.T) {
	const key = "issue:acme/app#1"
	comments := []Comment{{ID: 50, User: User{Login: "ada"}}}
	for _, fired := range []string{"", "bad", key + "@1:broken", key + "@-1", "issue:acme/other#1@49", "pull:acme/app#1@49"} {
		check := workCheck{fired: firedVersions(fired), afterRun: true}
		if got := workSig(check.addThread(nil, key, comments, "", "bot", false)); got != key+"@50" {
			t.Errorf("fired %q: got %q", fired, got)
		}
	}
	check := workCheck{fired: firedVersions(key + "@49,issue:acme/app#2@16"), afterRun: true}
	if got := workSig(check.addThread(nil, key, comments, "", "bot", false)); got != key+"@49" {
		t.Errorf("issue reply marked seen: %q", got)
	}
}
