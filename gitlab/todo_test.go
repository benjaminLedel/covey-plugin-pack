package gitlab

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

func todo(id int, action, targetType string, projectID int, path string, iid int) Todo {
	t := Todo{ID: id, ActionName: action, TargetType: targetType, State: "pending"}
	t.Project = &struct {
		ID                int    `json:"id"`
		PathWithNamespace string `json:"path_with_namespace"`
	}{ID: projectID, PathWithNamespace: path}
	t.Target.IID = iid
	return t
}

// TestHasWorkKindTodos checks the to-do gate (nur-wenn: gitlab:todos): a
// mention, a review request or an assignment wakes the agent once per target,
// a to-do of a kind that asks nothing of it does not, and the intake scope
// applies as it does to every other kind.
func TestHasWorkKindTodos(t *testing.T) {
	var todos []Todo
	var sawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v4/todos":
			sawQuery = r.URL.RawQuery
			json.NewEncoder(w).Encode(todos)
		case r.URL.Path == "/api/v4/issues":
			json.NewEncoder(w).Encode([]Issue{})
		case r.URL.Path == "/api/v4/merge_requests":
			json.NewEncoder(w).Encode([]MergeRequest{})
		case r.URL.Path == "/api/v4/user":
			json.NewEncoder(w).Encode(User{ID: 1, Username: "agent-bot"})
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	t.Setenv("COVEY_GITLAB_INTAKE_PROJECTS", "")

	sys := System{}
	cred := target.Credential{BaseURL: srv.URL, Token: "t"}
	ctx := context.Background()
	signed := func(kind string) (bool, string) {
		t.Helper()
		has, sig, err := sys.HasWorkSigned(ctx, cred, kind)
		if err != nil {
			t.Fatalf("HasWorkSigned(%s): %v", kind, err)
		}
		return has, sig
	}

	if has, _ := signed("todos"); has {
		t.Fatal("no to-do, no work")
	}
	if !strings.Contains(sawQuery, "state=pending") {
		t.Fatalf("the gate must ask for pending to-dos only: %s", sawQuery)
	}

	// A to-do that asks nothing of the agent does not wake it.
	todos = []Todo{todo(7, "build_failed", "MergeRequest", 15, "group/app", 4)}
	if has, _ := signed("todos"); has {
		t.Fatal("build_failed is the author gate's business, not a to-do wake")
	}

	// A mention on someone else's issue and a review request: one entry each,
	// versioned by the to-do id.
	todos = []Todo{
		todo(10, "mentioned", "Issue", 15, "group/app", 23),
		todo(11, "review_requested", "MergeRequest", 15, "group/app", 4),
	}
	has, sig := signed("todos")
	if !has || sig != "todoissue15!23@10,todomr15!4@11" {
		t.Fatalf("has=%v sig=%q", has, sig)
	}

	// A second mention on the same issue: still one entry, the newer id.
	todos = append(todos, todo(12, "directly_addressed", "Issue", 15, "group/app", 23))
	if _, sig := signed("todos"); sig != "todoissue15!23@12,todomr15!4@11" {
		t.Fatalf("a second to-do on the same target must move its version: %q", sig)
	}

	// inbox carries the to-dos along.
	if has, sig := signed("inbox"); !has || !strings.Contains(sig, "todoissue15!23@12") {
		t.Fatalf("inbox must include the to-dos: has=%v sig=%q", has, sig)
	}

	// The intake scope applies: a project outside it wakes nobody.
	t.Setenv("COVEY_GITLAB_INTAKE_PROJECTS", "group/other")
	if has, _ := signed("todos"); has {
		t.Fatal("a to-do outside the intake scope must not wake")
	}
	t.Setenv("COVEY_GITLAB_INTAKE_PROJECTS", "15")
	if has, _ := signed("todos"); !has {
		t.Fatal("the scope matches the numeric project id as well")
	}

	// A group-level to-do (no project) cannot be judged by the scope.
	t.Setenv("COVEY_GITLAB_INTAKE_PROJECTS", "")
	epic := todo(13, "mentioned", "Epic", 0, "", 2)
	epic.Project = nil
	todos = []Todo{epic}
	if has, _ := signed("todos"); has {
		t.Fatal("a to-do without a project must be left out")
	}
}

func TestMarkTodoDoneAction(t *testing.T) {
	var gotMethod, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		json.NewEncoder(w).Encode(Todo{ID: 42, State: "done"})
	}))
	defer srv.Close()
	cred := target.Credential{BaseURL: srv.URL, Token: "t"}

	if _, err := (System{}).Execute(context.Background(), "mark_todo_done", json.RawMessage(`{}`), cred); err == nil {
		t.Fatal("without todo_id the action must refuse")
	}
	out, err := System{}.Execute(context.Background(), "mark_todo_done", json.RawMessage(`{"todo_id":42}`), cred)
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v4/todos/42/mark_as_done" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	if m := out.(map[string]any); m["state"] != "done" {
		t.Fatalf("result = %v", m)
	}
	if !(System{}).WritesWorkSignature("gitlab:mark_todo_done") {
		t.Fatal("marking a to-do done moves the todos signature and must count as a write")
	}
	if (System{}).WritesWorkSignature("gitlab:list_todos") {
		t.Fatal("list_todos only reads")
	}
}

// TestHasWorkSignedSince checks the state after a run: an item that only the
// token holder wrote to since the firing advances, an item someone else wrote
// to keeps the version it was fired on — so the control plane does not take a
// person's note that arrived during the run for the agent's own.
func TestHasWorkSignedSince(t *testing.T) {
	notes := map[string][]Note{}
	var todos []Todo
	user := func(name string) struct {
		Username string `json:"username"`
	} {
		return struct {
			Username string `json:"username"`
		}{Username: name}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v4/user":
			json.NewEncoder(w).Encode(User{ID: 1, Username: "agent-bot"})
		case r.URL.Path == "/api/v4/issues":
			a := Issue{IID: 1, ProjectID: 15}
			a.References.Full = "group/app#1"
			b := Issue{IID: 2, ProjectID: 15}
			b.References.Full = "group/app#2"
			json.NewEncoder(w).Encode([]Issue{a, b})
		case r.URL.Path == "/api/v4/merge_requests":
			json.NewEncoder(w).Encode([]MergeRequest{})
		case r.URL.Path == "/api/v4/todos":
			json.NewEncoder(w).Encode(todos)
		case strings.HasSuffix(r.URL.Path, "/notes"):
			serveNotes(w, r, notes[r.URL.Path])
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	t.Setenv("COVEY_GITLAB_INTAKE_PROJECTS", "")
	cred := target.Credential{BaseURL: srv.URL, Token: "t"}
	ctx := context.Background()

	const one, two = "/api/v4/projects/15/issues/1/notes", "/api/v4/projects/15/issues/2/notes"
	notes[one] = []Note{{ID: 100, Body: "question", Author: user("ada")}}
	notes[two] = []Note{{ID: 101, Body: "another", Author: user("ada")}}
	todos = []Todo{todo(50, "mentioned", "Issue", 15, "group/app", 9)}
	_, fired, err := System{}.HasWorkSigned(ctx, cred, "inbox")
	if err != nil {
		t.Fatal(err)
	}

	// During the run: the agent answers on #1; on #2 the agent answers and
	// ada writes again right after; a second mention lands on #9.
	notes[one] = append(notes[one], Note{ID: 102, Body: "answer", Author: user("agent-bot")})
	notes[two] = append(notes[two],
		Note{ID: 103, Body: "answer", Author: user("agent-bot")},
		Note{ID: 104, Body: "follow-up", Author: user("ada")})
	todos = append(todos, todo(51, "mentioned", "Issue", 15, "group/app", 9))

	has, sig, err := System{}.HasWorkSignedSince(ctx, cred, "inbox", fired)
	if err != nil || !has {
		t.Fatalf("has=%v err=%v", has, err)
	}
	want := "issue15!1@102,issue15!2@101,todoissue15!9@50"
	if sig != want {
		t.Fatalf("after the run = %q, want %q", sig, want)
	}

	// Without a firing state there is nothing to hold back.
	_, plain, _ := System{}.HasWorkSigned(ctx, cred, "inbox")
	if _, sig, _ := (System{}).HasWorkSignedSince(ctx, cred, "inbox", ""); sig != plain {
		t.Fatalf("without fired the state must be reported as it stands: %q vs %q", sig, plain)
	}
}

func TestThreadKey(t *testing.T) {
	for key, want := range map[string]string{"issue15!23": "issue", "mr15!4": "mr", "mra15!4": "mra"} {
		kind, p, i, ok := threadKey(key)
		if !ok || kind != want || p != 15 || (i != 23 && i != 4) {
			t.Errorf("threadKey(%q) = %s %d %d %v", key, kind, p, i, ok)
		}
	}
	if _, _, _, ok := threadKey("todoissue15!2"); ok {
		t.Error("a to-do key is not a thread key")
	}
	if n, ok := noteVersion("120:conflict"); !ok || n != 120 {
		t.Errorf("noteVersion = %d %v", n, ok)
	}
	if _, ok := noteVersion("2026-12-01T10:00:00Z"); ok {
		t.Error("an updated_at stamp is not a note id")
	}
}
