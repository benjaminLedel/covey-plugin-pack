package gitlab

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// Todo is one entry of the token holder's GitLab to-do list. GitLab writes it
// for exactly the events that are addressed to a person: an @-mention, a
// review request, an assignment, an approval that is waiting. With a token of
// its own per agent (the provisioned group access tokens), the list is that
// agent's personal inbox — which no other source in the API is.
type Todo struct {
	ID         int    `json:"id"`
	ActionName string `json:"action_name"`
	TargetType string `json:"target_type"`
	TargetURL  string `json:"target_url"`
	Body       string `json:"body"`
	State      string `json:"state"`
	CreatedAt  string `json:"created_at"`
	// Project is null for a group-level target (an epic); such a to-do has no
	// project for the intake scope to judge and is left out of the gate.
	Project *struct {
		ID                int    `json:"id"`
		PathWithNamespace string `json:"path_with_namespace"`
	} `json:"project"`
	Author struct {
		Username string `json:"username"`
	} `json:"author"`
	Target struct {
		IID   int    `json:"iid"`
		Title string `json:"title"`
	} `json:"target"`
}

// ListPendingTodos — GET /todos?state=pending: the to-dos of the token holder
// that nobody has marked done yet. One page of 100: the list is a queue that
// the agent works off, and a backlog beyond that wakes it just the same.
func (c *Client) ListPendingTodos(ctx context.Context) ([]Todo, error) {
	var out []Todo
	err := c.do(ctx, http.MethodGet, "/todos?state=pending&per_page=100", nil, &out)
	return out, err
}

// MarkTodoDone — POST /todos/{id}/mark_as_done.
func (c *Client) MarkTodoDone(ctx context.Context, id int) (Todo, error) {
	var out Todo
	err := c.do(ctx, http.MethodPost, fmt.Sprintf("/todos/%d/mark_as_done", id), nil, &out)
	return out, err
}

// todoWakes are the to-do actions that ask the agent for something. The rest
// (build_failed, unmergeable, marked, member_access_requested, …) either
// reach the author through the author gate already or are not a request to
// the agent at all.
var todoWakes = map[string]bool{
	"mentioned":          true,
	"directly_addressed": true,
	"review_requested":   true,
	"assigned":           true,
	"approval_required":  true,
}

// todoTargetKind maps a to-do's target type onto the key prefix of its work
// entry. Newer GitLab versions report issues as work items; both are the same
// thing to the agent.
func todoTargetKind(targetType string) (string, bool) {
	switch targetType {
	case "Issue", "WorkItem":
		return "todoissue", true
	case "MergeRequest":
		return "todomr", true
	}
	return "", false
}

// todosPending is the to-do gate (nur-wenn: gitlab:todos, and part of
// gitlab:inbox): one work entry per target (project + issue or merge request)
// that has a pending to-do of a waking kind, versioned by the highest to-do id
// on that target. A second mention on the same issue therefore moves the
// version and wakes the agent again; a to-do marked done (by the agent, or by
// GitLab itself when the agent acts on the target) leaves the list, and with
// it the signature.
//
// What this adds over the other kinds is reach: an @-mention on an issue that
// is not assigned to the agent, a review request, a comment that addresses the
// agent on someone else's merge request — none of those shows up in a list of
// assigned items, and all of them produce a to-do.
func todosPending(ctx context.Context, gc *Client) ([]target.WorkEntry, error) {
	todos, err := gc.ListPendingTodos(ctx)
	if err != nil {
		return nil, err
	}
	newest := map[string]int{}
	for _, t := range todos {
		if !todoWakes[t.ActionName] || t.Project == nil || t.Target.IID == 0 {
			continue
		}
		prefix, ok := todoTargetKind(t.TargetType)
		if !ok || !projectInScope(t.Project.ID, t.Project.PathWithNamespace) {
			continue
		}
		key := fmt.Sprintf("%s%d!%d", prefix, t.Project.ID, t.Target.IID)
		if t.ID > newest[key] {
			newest[key] = t.ID
		}
	}
	if len(newest) == 0 {
		return nil, nil
	}
	waiting := make([]target.WorkEntry, 0, len(newest))
	for key, id := range newest {
		waiting = append(waiting, target.WorkEntry{Key: key, Version: strconv.Itoa(id)})
	}
	return waiting, nil
}

// HasWorkSignedSince is HasWorkSigned for the moment after a run: the state
// now, except that an item which received activity from SOMEONE ELSE since
// `fired` (the signature the run was woken on) keeps the version it had in
// `fired`. The control plane writes what it gets here into the watermark for
// the items the run worked on; an item reported at its old version counts as
// not worked on, so whatever arrived during the run wakes the agent again
// instead of being taken for the agent's own comment.
//
// "Someone else" is anyone but the token holder. With a token of its own per
// agent that is exact; under a shared identity a colleague agent's note on the
// same item in the same window still counts as the agent's own — which is
// where the control plane stood before for every item.
//
// What can be decided:
//   - a thread entry (issue, mr, mra) whose version is a note id: the notes
//     newer than the fired id are read, and one by another author keeps the
//     item where it was;
//   - a to-do entry: a new to-do on the target is by definition someone
//     else's doing (GitLab does not write to-dos for one's own actions).
//
// Everything else (the updated_at overflow of the issue gate, an item that
// was not in `fired`) is reported as it stands now, as HasWorkSigned would.
func (System) HasWorkSignedSince(ctx context.Context, cred target.Credential, kind, fired string) (bool, string, error) {
	has, sig, err := System{}.HasWorkSigned(ctx, cred, kind)
	if err != nil || !has {
		return has, sig, err
	}
	firedEntries, ok := target.WorkEntries(fired)
	nowEntries, ok2 := target.WorkEntries(sig)
	if !ok || !ok2 || len(firedEntries) == 0 {
		return has, sig, nil
	}
	firedAt := make(map[string]string, len(firedEntries))
	for _, e := range firedEntries {
		firedAt[e.Key] = e.Version
	}
	gc := NewClient(cred.BaseURL, cred.Token)
	var me string
	for i, e := range nowEntries {
		was, seen := firedAt[e.Key]
		if !seen || was == e.Version {
			continue
		}
		if strings.HasPrefix(e.Key, "todo") {
			nowEntries[i].Version = was
			continue
		}
		firedNote, ok := noteVersion(was)
		if !ok {
			continue
		}
		kindPrefix, projectID, iid, ok := threadKey(e.Key)
		if !ok {
			continue
		}
		if me == "" {
			u, err := gc.CurrentUser(ctx)
			if err != nil {
				return false, "", err
			}
			me = u.Username
		}
		var p NotesPage
		if kindPrefix == "issue" {
			p, err = gc.ListNotes(ctx, projectID, iid, notesWindowInternal, 1)
		} else {
			p, err = gc.ListMRNotes(ctx, projectID, iid, notesWindowInternal, 1)
		}
		if err != nil {
			return false, "", err
		}
		for _, n := range p.Notes {
			if n.ID > firedNote && n.Author.Username != me {
				nowEntries[i].Version = was
				break
			}
		}
	}
	return has, target.WorkSignature(nowEntries), nil
}

// noteVersion reads the note id out of a thread entry's version ("120", or
// "120:conflict" for a merge request in conflict). An updated_at stamp is not
// one, and says so.
func noteVersion(v string) (int, bool) {
	head, _, _ := strings.Cut(v, ":")
	n, err := strconv.Atoi(head)
	return n, err == nil
}

// threadKey splits a thread entry's key ("issue15!23", "mr15!4", "mra15!4")
// back into its parts.
func threadKey(key string) (kind string, projectID, iid int, ok bool) {
	for _, k := range []string{"issue", "mra", "mr"} {
		rest, found := strings.CutPrefix(key, k)
		if !found {
			continue
		}
		p, i, found := strings.Cut(rest, "!")
		if !found {
			return "", 0, 0, false
		}
		pid, err1 := strconv.Atoi(p)
		n, err2 := strconv.Atoi(i)
		if err1 != nil || err2 != nil {
			return "", 0, 0, false
		}
		return k, pid, n, true
	}
	return "", 0, 0, false
}
