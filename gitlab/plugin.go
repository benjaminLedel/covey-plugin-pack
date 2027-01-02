package gitlab

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// System binds GitLab in as a target-system plugin to the target registry: the
// webhook entry (token check, idempotency, correlation), the agent actions and
// the action documentation for the system prompt.
type System struct{}

func init() {
	target.Register(target.Descriptor{
		Env: []string{
			"COVEY_GITLAB_CHECKOUT_MAX_MB",
			"COVEY_GITLAB_INTAKE_PROJECTS",
		},
		Name:        "gitlab",
		Label:       "GitLab",
		Description: "GitLab issues as the working set: find issues (list_projects/list_issues, by milestone too), file externally reported bugs as a ticket (create_issue), maintain the working state on the board (set_labels/assign), plan an undertaking as a delivery lead — cut a milestone, move its date, close it and above all put tickets and merge requests into it (list_milestones/create_milestone/update_milestone/set_milestone), check out source code, set the project up and verify bugs against the code (checkout + sandbox shell), read screenshots/images attached to issues (download_upload + vision), attach your own screenshots to an MR/an issue (upload + comment_mr), develop fixes — commit onto a feature branch (commit), open a merge request to your manager (create_merge_request, optionally with a QA agent as reviewer) and live the review loop: on every heartbeat run check open MRs for new review feedback (list_merge_requests/list_mr_notes/comment_mr), diagnose red CI yourself (list_pipelines/list_pipeline_jobs/get_job_log) and react to the merge. Usable as a QA/test agent too: test others' MRs in which you are entered as reviewer end to end, give feedback and, where assigned, close the acceptance with the merge (set_reviewer/approve_mr/merge_mr, nur-wenn: gitlab:review). Intake through HEARTBEAT.md (polling), auth by API token (the secrets gitlab_token + gitlab_url).",
		Kind:        "builtin",
		Category:    target.CategoryCode,
		Scopes:      []string{"read", "write", "comment", "merge"},
		System:      System{},
		// Automatic access provisioning: the group the agents' group access
		// tokens are created in (secret gitlab_provisioner_group).
		ProvisionParams: []string{"group"},
		SetupDoc: `1. Create a bot user of its own in GitLab (covey-bot, say), add it to the
   target projects and, as that user, generate an access token with the
   scope "api". Role: reporter suffices for reading/commenting; if the agent
   is to push fixes and open merge requests (commit /
   create_merge_request), it needs developer. A QA agent that is to close its
   acceptance with the merge (merge_mr) needs developer as well — maintainer on
   protected target branches.

2. Store under Secrets and assign to the agent:
   gitlab_url   = https://gitlab.example.com   (without /api/v4)
   gitlab_token = the token from step 1

3. Enable in the agent's ACCESS.md:
   - system: gitlab scope: read,write,comment
   For a QA agent that is to merge, add the scope merge. Whoever wants to
   forbid the merge for a particular agent despite the role either lists the
   tools explicitly in ACCESS.md (tools: without merge_mr) or rules the subject
   gitlab:merge_mr by a guard rail — with "ask" every merge goes through the
   Approvals page.
   The milestone actions (create_milestone, update_milestone, set_milestone)
   sit under the same scope write. A DELIVERY LEAD that plans but does not
   develop therefore needs write — and should be cut down to what it actually
   does with the tool list, because otherwise the same scope also opens
   commit and create_merge_request to it:
   - system: gitlab scope: read,write,comment
     tools: list_projects, list_issues, get_issue, list_notes, get_note,
            comment, set_labels, assign, list_milestones, get_milestone,
            create_milestone, update_milestone, set_milestone
   In GitLab itself reporter is enough for this — managing milestones does
   not need developer. So a planning agent gets a token that cannot push.

4. Intake by heartbeat (GitLab has no webhook — the agent takes up work
   exclusively by polling) — two separate entries in the agent's
   HEARTBEAT.md, each gated on its own:
   - alle: 15m nur-wenn: gitlab:issues titel: Review GitLab issues aufgabe:
     Find open issues (list_issues state=opened), work on the new ones and check
     with list_notes whether your queries have been answered. For bugs: fetch the
     code with checkout and verify the claim against the source.
   - alle: 15m nur-wenn: gitlab:mr titel: Look after merge requests aufgabe:
     Check your open merge requests (list_merge_requests state=opened) for
     new review feedback (list_mr_notes), work it in and react to
     merge/close.
   (The sub-scope after the colon saves the expensive agent run deliberately:
    nur-wenn: gitlab:issues fires on ANY open issue in the intake scope
    (for agents that triage all open issues),
    nur-wenn: gitlab:mr only when one of your open MRs has unanswered
    review feedback. That way both tasks run separately without one of them
    firing for the other's work. nur-wenn: gitlab without a sub-scope
    checks both together — only needed if you want both jobs in ONE task.)
    IMPORTANT — if your playbook works only on issues ASSIGNED TO YOU (list_issues
    assigned=true), use nur-wenn: gitlab:issues:assigned. Then only an open issue
    assigned to you wakes you — otherwise every open issue of someone else's
    in the scope would start your agent needlessly in every interval.
    Colleagues hand you MERGE REQUESTS too (assigned to you: "please check
    and merge")? Use nur-wenn: gitlab:inbox — assigned issues, assigned
    merge requests and pending to-dos in one gate; gitlab:mrs:assigned
    covers the merge requests alone. People @-mention the agent or request
    its review? nur-wenn: gitlab:todos wakes on the bot user's pending
    GitLab to-dos (mentioned, directly addressed, review requested,
    assigned, approval required) — it needs a token of the agent's own,
    since a to-do belongs to the token holder. The agent answers on the
    issue or merge request and marks the to-do done (mark_todo_done). Your own merge requests also wake you under
    nur-wenn: gitlab:mr when they are in conflict with the target branch:
    bring them up to date without waiting for a review.
    Looking after a PERSON's issues instead (your manager's, say)? Use
    nur-wenn: gitlab:issues:assignee:<username>, or narrowed to one project
    nur-wenn: gitlab:issues:assignee:<username>:<group/project>, and list them
    with list_issues {"assignee":"<username>","project_id":N}. Every open
    issue of ONE project: nur-wenn: gitlab:issues:project:<group/project>.
   Optional project filter (applies to list_issues/list_projects):
   COVEY_GITLAB_INTAKE_PROJECTS="group/support"   (empty = all)

Automatic alternative to steps 1 and 2 (optional): with "Automatic access
provisioning" switched on in the organization's administration, covey
creates each agent's own group access token when the agent is hired and
revokes it when the agent is deleted. Store once, as organization secrets:
   gitlab_url                = https://gitlab.example.com
   gitlab_provisioner_token  = a personal access token (scope api) of a
                               user who is Owner of the group. Not a
                               group or project access token: GitLab
                               refuses to let those create access tokens
                               ("User does not have permission to create
                               group access token"), whatever their role
   gitlab_provisioner_group  = the group path or id (e.g. acme/agents)
The token is named covey-<agent-slug>, gets Reporter for an agent with
scope read only and Developer for write/comment — never more; an agent
that is to merge into protected branches still needs Maintainer granted
by hand. An agent with its own gitlab_token is left alone.

Details: docs/ops-gitlab.md in the repository.`,
	})
}

func (System) Name() string { return "gitlab" }

// issueProjectPath derives the project path from the full reference
// ("group/support#23") — the issue API does not return path_with_namespace
// directly. An empty return value when no reference is present; the intake
// filter then only matches through the numeric project id.
func issueProjectPath(i Issue) string {
	if idx := strings.LastIndex(i.References.Full, "#"); idx > 0 {
		return i.References.Full[:idx]
	}
	return ""
}

// issueGate reads the nur-wenn kinds that narrow the issue gate by person and
// project (the "issues:" in front may be "issue:" or left out):
//
//	issues:assignee:<username>                  that person's open issues
//	issues:assignee:<username>:<group/project>  …in one project
//	issues:project:<group/project>              every open issue of one project
//
// ok is false for every other kind. A gate whose username or project is empty
// comes back ok with an error, so that it is refused instead of falling
// through to "everything".
func issueGate(kind string) (f IssueFilter, ok bool, err error) {
	rest := kind
	for _, p := range []string{"issues:", "issue:"} {
		if strings.HasPrefix(rest, p) {
			rest = rest[len(p):]
			break
		}
	}
	f.State = "opened"
	switch {
	case rest == "assignee" || strings.HasPrefix(rest, "assignee:"):
		login, project, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(rest, "assignee"), ":"), ":")
		f.Assignee = strings.TrimPrefix(strings.TrimSpace(login), "@")
		f.Project = strings.Trim(strings.TrimSpace(project), "/")
		if f.Assignee == "" {
			return f, true, fmt.Errorf("gitlab:issues:assignee needs a username (gitlab:issues:assignee:<username>[:<group/project>])")
		}
		return f, true, nil
	case rest == "project" || strings.HasPrefix(rest, "project:"):
		f.Project = strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(rest, "project"), ":")), "/")
		if f.Project == "" {
			return f, true, fmt.Errorf("gitlab:issues:project needs a project (gitlab:issues:project:<group/project>)")
		}
		return f, true, nil
	}
	return IssueFilter{}, false, nil
}

// mrProjectPath derives the project path from the full MR reference
// ("group/project!9") — as issueProjectPath, but split at the "!".
func mrProjectPath(m MergeRequest) string {
	if idx := strings.LastIndex(m.References.Full, "!"); idx > 0 {
		return m.References.Full[:idx]
	}
	return ""
}

// HasWork (target.WorkChecker): the control plane's cheap pre-check for
// nur-wenn: heartbeats. Without a webhook GitLab takes up work purely by
// polling; this check saves the (expensive) agent wake-up when there is nothing
// to do at the moment. Work is present when ONE of the following holds:
//
//   - There is an open issue in the intake scope (the global GET /issues,
//     followed by the COVEY_GITLAB_INTAKE_PROJECTS filter) — what the agent
//     would not see does not wake it either — on which the bot has not yet
//     answered last.
//   - The bot has an open merge request it opened itself with unanswered
//     review feedback (the last non-system comment comes from someone other
//     than the bot). That carries the review loop without a webhook.
//
// The completion of a merge needs no branch of its own: if the associated issue
// is still open, it wakes through the issue branch; if it was closed
// automatically on the merge, there is nothing left to do. What counts
// everywhere is the **edge** (has something happened since the bot's last
// move?), not the level (is anything open anywhere?) — otherwise the same
// unfinished item wakes the agent afresh in every interval.
func (System) HasWork(ctx context.Context, cred target.Credential) (bool, error) {
	has, _, err := System{}.HasWorkSigned(ctx, cred, "")
	return has, err
}

// HasWorkKind (target.KindWorkChecker) gates a single kind of work so that
// several heartbeats (nur-wenn: gitlab:issues, :mr, :review) fire separately:
//
//   - "issues"/"issue"  → is ANY open issue in the intake scope waiting for a
//     reaction (for agents that triage all open issues)?
//   - "issues:assigned"/"assigned" → is an open issue waiting that is ASSIGNED
//     to the bot user itself (scope=assigned_to_me)? Exactly that is what an
//     agent needs whose playbook only works on its own issues (list_issues
//     assigned=true) — otherwise every open issue of someone else's in the
//     scope wakes it. "Waiting" means in both cases: the bot has not yet
//     commented there last (see issueWorkPending).
//   - "issues:assignee:<username>[:<project>]" → is an open issue waiting that
//     is assigned to that PERSON, optionally only in one project (path or
//     numeric id)? For an agent that looks after someone else's queue — its
//     manager's, say — in one project, beside the installation-wide intake
//     scope rather than instead of it.
//   - "issues:project:<project>" → is any open issue of that one project
//     waiting? gitlab:issues for a single project, per heartbeat.
//   - "mr"/"mrs"        → is one of the MRs the bot opened ITSELF waiting for
//     an answer (the author's view, the developer review loop)?
//   - "review"/"reviews" → is one of the MRs in which the bot is entered as
//     REVIEWER waiting for its review (the QA/test view)?
//   - "mrs:assigned"/"mr:assigned" → is an open MR ASSIGNED to the bot (and
//     not opened by it) waiting for it — a handoff such as "please check and
//     merge"?
//   - "todos"/"todo"    → is a pending GitLab to-do of the bot user waiting
//     (mentioned, directly_addressed, review_requested, assigned,
//     approval_required)? It reaches what no list of assigned items shows:
//     an @-mention on someone else's issue, a review request, a comment that
//     addresses the bot on a foreign merge request.
//   - "inbox"           → "issues:assigned", "mrs:assigned" and "todos"
//     together: all work handed to the bot, whichever form it arrives in.
//   - otherwise         → both of HasWork, fail-open on an unknown scope.
func (System) HasWorkKind(ctx context.Context, cred target.Credential, kind string) (bool, error) {
	has, _, err := System{}.HasWorkSigned(ctx, cred, kind)
	return has, err
}

// HasWorkSigned (target.SignedWorkChecker) is the actual check: besides the
// yes/no it returns the signature of the waiting items so that the control
// plane does not wake twice on the same state. An agent may thereby end a run
// silently — the QA colleague's feedback was an approval, there is nothing to
// do — without being woken again in the next interval. If, by contrast, a new
// contribution or a push comes along, the signature changes and the agent wakes
// up. Whether a piece of feedback means work (reported defects) or only
// information (an approval) is thus decided by the agent and not by the gate.
func (System) HasWorkSigned(ctx context.Context, cred target.Credential, kind string) (bool, string, error) {
	gc := NewClient(cred.BaseURL, cred.Token)
	var (
		waiting []target.WorkEntry
		err     error
	)
	if f, ok, gateErr := issueGate(kind); ok {
		if gateErr != nil {
			return false, "", gateErr
		}
		waiting, err = issuesWaiting(ctx, gc, f)
		if err != nil {
			return false, "", err
		}
		return len(waiting) > 0, workSig(waiting), nil
	}
	switch kind {
	case "issues", "issue":
		waiting, err = issueWorkPending(ctx, gc, false)
	case "issues:assigned", "issue:assigned", "assigned":
		waiting, err = issueWorkPending(ctx, gc, true)
	case "mr", "mrs":
		waiting, err = mrReviewPending(ctx, gc)
	case "review", "reviews":
		waiting, err = mrReviewAssignedPending(ctx, gc)
	case "mrs:assigned", "mr:assigned":
		waiting, err = mrAssignedPending(ctx, gc)
	case "todos", "todo":
		waiting, err = todosPending(ctx, gc)
	case "inbox":
		// Everything handed to the bot: assigned issues, assigned merge
		// requests and the pending to-dos (mentions, review requests). One
		// gate for a "Posteingang" heartbeat, so a handoff reaches the agent
		// whichever form it arrives in.
		waiting, err = issueWorkPending(ctx, gc, true)
		if err == nil {
			var mrs []target.WorkEntry
			if mrs, err = mrAssignedPending(ctx, gc); err == nil {
				waiting = append(waiting, mrs...)
			}
		}
		if err == nil {
			var todos []target.WorkEntry
			if todos, err = todosPending(ctx, gc); err == nil {
				waiting = append(waiting, todos...)
			}
		}
	default:
		// Without a sub-scope both count — issues AND one's own review loop.
		waiting, err = issueWorkPending(ctx, gc, false)
		if err == nil {
			var mrs []target.WorkEntry
			if mrs, err = mrReviewPending(ctx, gc); err == nil {
				waiting = append(waiting, mrs...)
			}
		}
	}
	if err != nil {
		return false, "", err
	}
	return len(waiting) > 0, workSig(waiting), nil
}

// sigWritingActions are the actions whose execution can move the signature of
// HasWorkSigned. That signature is built from the newest note id per thread
// (threadSig) plus the set of threads in scope, so everything that writes a
// note — including the system notes GitLab itself appends on assign, label,
// approval, push and merge — belongs in here, and only genuine reads stay out.
//
// The names are the ones from ActionSubject without the "gitlab:" prefix, hence
// comment_internal/comment_external for the two forms of `comment`.
//
// A NEW WRITING ACTION HAS TO BE ADDED HERE. If one is missing, the control
// plane takes the agent's own note for foreign activity and wakes it once more
// for its own comment; the run then finds nothing to do and stays silent, so
// the second wake settles the state — noisy, not endless.
var sigWritingActions = map[string]bool{
	"comment_internal":     true,
	"comment_external":     true,
	"comment_mr":           true,
	"create_issue":         true,
	"create_merge_request": true,
	"commit":               true,
	"set_state":            true,
	"assign":               true,
	"set_labels":           true,
	"set_reviewer":         true,
	"approve_mr":           true,
	"merge_mr":             true,
	"escalate":             true,
	// mark_todo_done writes no note, but it takes the to-do off the list the
	// todos kind signs — the agent's own move, which must not wake it again.
	"mark_todo_done": true,
	// set_milestone writes a system note onto the item ("changed milestone to
	// %X") and moves its updated_at — the agent's own activity, exactly like
	// set_labels next door.
	//
	// create_milestone and update_milestone are deliberately NOT in here. The
	// signature is read per ITEM (project + iid + highest note id, and the
	// issue's updated_at); cutting a milestone or moving its due date writes
	// on no issue and on no merge request, so it changes nothing the signature
	// looks at. Listing them would be worse than the omission this list warns
	// about above: a run that only touched a milestone would advance the
	// watermark, and everything that arrived from outside during that run
	// counts as handled and wakes nobody again. An action missing here costs a
	// superfluous wake-up; an action wrongly here loses one.
	"set_milestone": true,
}

// WritesWorkSignature (target.SignatureWriter) answers whether an executed
// action of this system can have changed the work signature — see the interface
// for what the control plane concludes from a "no".
func (System) WritesWorkSignature(subject string) bool {
	return sigWritingActions[strings.TrimPrefix(subject, "gitlab:")]
}

// issueMaxNotesChecks caps the comment check of issueWorkPending: the check
// runs in every heartbeat interval and must not run away with the number of
// open issues. Whoever has more open issues than that gets woken — the call
// "which of them is new" is then made by the agent itself.
const issueMaxNotesChecks = 30

// issueWorkPending: is at least one open issue in the intake scope waiting for
// the agent? The global GET /issues, followed by the
// COVEY_GITLAB_INTAKE_PROJECTS filter — what the agent would not see through
// list_issues does not wake it either. assignedOnly=true counts only the issues
// assigned to the bot user (scope=assigned_to_me) — fitting for a playbook that
// works exclusively on assigned issues; otherwise every open issue of someone
// else's in the scope would wake the agent.
//
// The original design tried edge detection: an open issue counted as work only
// while the last non-system comment did NOT come from the bot — the same
// author comparison mrReviewPending used to make, and broken for the identical
// reason (see there): this organization has no per-role bot accounts, every
// agent authenticates as the same shared identity, so a colleague agent's
// triage comment is indistinguishable from the bot's own. The comparison could
// therefore never observe a real handoff between roles; it just always saw
// "the bot wrote last" and rested forever.
//
// Every open, in-scope issue now counts as work, unconditionally — level
// detection, same fallback as mrReviewPending, for the same undecidability.
// That sounds like it would wake every "Zugewiesene Issues sichten" heartbeat
// on every already-commented issue in every interval, but it does not: the
// signature this function returns per issue is the highest comment id seen
// (threadSig), and the caller (heartbeatHasWork in the orchestrator) only
// actually creates a task when that signature has CHANGED since the last
// firing — an unchanged, already-triaged issue keeps producing the same
// signature and stays silent. The volume risk was in re-inspecting the same
// settled issue on every tick, not in waking on it once when it first
// legitimately looks unprocessed.
//
// The contract that follows: **an agent that has worked on an issue must
// comment there.** A silent run counts as "not yet worked on" and wakes again
// — with a real handoff, that comment now needs to change the note count for
// the new signature to differ, which any real comment does.
func issueWorkPending(ctx context.Context, gc *Client, assignedOnly bool) ([]target.WorkEntry, error) {
	return issuesWaiting(ctx, gc, IssueFilter{State: "opened", Assigned: assignedOnly})
}

// issuesWaiting is issueWorkPending for any filter. With f.Project the list
// comes from that project alone (GET /projects/{path}/issues), and the
// installation-wide intake scope still applies on top.
func issuesWaiting(ctx context.Context, gc *Client, f IssueFilter) ([]target.WorkEntry, error) {
	issues, err := gc.ListIssuesWhere(ctx, 0, f)
	if err != nil {
		return nil, err
	}
	inScope := issues[:0]
	for _, i := range issues {
		if projectInScope(i.ProjectID, issueProjectPath(i)) {
			inScope = append(inScope, i)
		}
	}
	if len(inScope) == 0 {
		return nil, nil
	}
	if len(inScope) > issueMaxNotesChecks {
		// Too many open issues to afford a ListNotes per issue. Fall back to the
		// timestamps GitLab already sent with the list — one request, no extra
		// round-trips, and updated_at moves on every comment, label change and
		// edit, which is what the per-issue signature was watching for.
		//
		// The earlier fallback carried only len(inScope). That made the gate
		// count-sensitive and nothing else: with a stable number of assigned
		// issues the signature never changed and the heartbeat rested for as long
		// as that held — observed in this organization as "Zugewiesene Issues
		// sichten" going silent for 15 hours across 100 assigned issues while
		// the merge-request gate next to it kept firing every quarter of an hour.
		// A count is also blind in the worst direction: one issue closing while
		// another opens leaves it unchanged.
		return issueStampSigs(inScope), nil
	}
	var waiting []target.WorkEntry
	for _, i := range inScope {
		// The internal window: the check needs the END of the thread — the last
		// comment and the highest note id. It does not go into any context, so it
		// may be generous.
		p, err := gc.ListNotes(ctx, i.ProjectID, i.IID, notesWindowInternal, 1)
		if err != nil {
			return nil, err
		}
		waiting = append(waiting, threadSig("issue", i.ProjectID, i.IID, p.Notes))
	}
	return waiting, nil
}

// issueDescriptionSnippet is how much of an issue description a LIST answer
// carries. A triage run needs enough to tell tickets apart and decide which one
// to open; the full text is one get_issue away.
const issueDescriptionSnippet = 280

// abridgeIssue shortens the description for a list answer. Once ListIssues
// walks every page, a shared account with a real backlog returns a few hundred
// issues, and full descriptions would put the entire backlog into the model's
// context on every triage run — several times an hour, per agent. The
// truncation is marked rather than silent: an agent that sees a cut text knows
// to fetch the rest instead of concluding the ticket is underspecified.
//
// No plugin code reads Description from a list result (it is a write parameter
// for create_issue/create_merge_request), so nothing downstream depends on the
// full text being here.
func abridgeIssue(i Issue) Issue {
	r := []rune(i.Description)
	if len(r) <= issueDescriptionSnippet {
		return i
	}
	i.Description = string(r[:issueDescriptionSnippet]) +
		" […gekürzt, get_issue liefert den vollen Text]"
	return i
}

// issueStampSigs is the overflow signature of issueWorkPending: one entry per
// issue, built from the data the list response already carried. Deliberately a
// slice rather than one condensed string — workSig sorts and hashes it anyway,
// and per-issue entries keep the signature stable against GitLab's updated_at
// ordering of the list itself.
//
// A missing updated_at (an older GitLab, a trimmed response) degrades to the
// issue's identity alone. That is the previous behavior for that issue, not an
// error: the gate then still notices it arriving or leaving, just not edits to
// it.
func issueStampSigs(issues []Issue) []target.WorkEntry {
	out := make([]target.WorkEntry, 0, len(issues))
	for _, i := range issues {
		out = append(out, target.WorkEntry{Key: fmt.Sprintf("issue%d!%d", i.ProjectID, i.IID), Version: i.UpdatedAt})
	}
	return out
}

// threadSig describes a waiting item in such a way that the description changes
// exactly when something new has happened there: the project, the number and
// the highest note id of the thread. GitLab hands out note ids monotonically
// and records pushes as a system note too — new commits therefore change the
// signature along with them without costing an additional request.
func threadSig(kind string, projectID, iid int, notes []Note) target.WorkEntry {
	last := 0
	for _, n := range notes {
		if n.ID > last {
			last = n.ID
		}
	}
	return target.WorkEntry{Key: fmt.Sprintf("%s%d!%d", kind, projectID, iid), Version: strconv.Itoa(last)}
}

// workSig condenses the waiting items into the SDK's work signature: one
// "<key>@<version>" entry per item, sorted, because GitLab returns them by
// updated_at — otherwise the signature would change through the order alone.
// A host reads the items back from it (covey's workflows run one case per
// item); the string is the same one this plugin always wrote, so no gated
// heartbeat sees a change on the upgrade.
func workSig(waiting []target.WorkEntry) string {
	return target.WorkSignature(waiting)
}

// SignsWorkItems (target.ItemSigner): every kind of this gate signs its
// waiting issues and merge requests item by item, through workSig.
func (System) SignsWorkItems() bool { return true }

// lastHumanNoteIsMine serves the reviewer path and the handoff gate
// (mrAssignedPending). Both need a distinct identity per role; neither may be
// turned into level detection (and a loop) incidentally while the
// shared-identity author path is repaired.
func lastHumanNoteIsMine(notes []Note, me string) bool {
	for i := len(notes) - 1; i >= 0; i-- {
		if notes[i].System {
			continue
		}
		return notes[i].Author.Username == me
	}
	return false
}

// mrReviewPending checks whether one of the bot's open, self-opened merge
// requests might be waiting for an answer.
//
// The original check compared the last non-system comment's author against
// the bot's own identity: someone else's comment meant feedback was waiting,
// the bot's own comment meant already answered. That assumes every role
// authenticates as its own GitLab account. This organization has none — the
// architect, developer, QA and security agents all authenticate as the SAME
// shared identity (no bot accounts exist here, see docs/ops-gitlab.md), so a
// colleague agent's comment is indistinguishable from the bot's own last
// remark. The author comparison can therefore never observe a real handoff;
// it silently starves the heartbeat instead of catching it — measured in
// production, every one of a real MR's back-and-forth review rounds sat
// unpicked-up for hours because of exactly this (order-system-app!47).
//
// The fix drops to the coarser distinction that IS still decidable without
// per-agent identity: has any conversation started on this MR at all? A
// freshly opened MR with zero non-system comments is not yet waiting for
// anything — nobody has said anything to react to. The moment a first
// comment lands, from either side, the MR might be waiting on this bot; since
// authorship can't disambiguate that, the answer defaults to yes. The cost is
// an occasional unnecessary wake on an MR that is actually settled — the
// agent's own idempotency check (list_mr_notes before acting) absorbs that
// cheaply, run after run, at a fraction of the cost of never being woken at
// all.
func mrReviewPending(ctx context.Context, gc *Client) ([]target.WorkEntry, error) {
	mrs, err := gc.ListMyOpenMergeRequests(ctx)
	if err != nil {
		return nil, err
	}
	inScope := mrs[:0]
	for _, m := range mrs {
		if projectInScope(m.ProjectID, mrProjectPath(m)) {
			inScope = append(inScope, m)
		}
	}
	if len(inScope) == 0 {
		return nil, nil
	}
	var waiting []target.WorkEntry
	for _, m := range inScope {
		p, err := gc.ListMRNotes(ctx, m.ProjectID, m.IID, notesWindowInternal, 1)
		if err != nil {
			return nil, err
		}
		// A merge request that can no longer be merged is waiting on its author
		// even when nobody has said a word: nobody else will rebase it. Without
		// this an MR that fell behind its target branch before its first review
		// sat untouched for good — observed as two merge requests in conflict
		// for a day while every gate around them reported "no work".
		if mrNeedsRebase(m) {
			e := threadSig("mr", m.ProjectID, m.IID, p.Notes)
			e.Version += ":conflict"
			waiting = append(waiting, e)
			continue
		}
		for _, n := range p.Notes {
			if !n.System {
				waiting = append(waiting, threadSig("mr", m.ProjectID, m.IID, p.Notes))
				break
			}
		}
	}
	return waiting, nil
}

// mrNeedsRebase reports whether a merge request has fallen behind its target
// branch so far that only its author can bring it back: a conflict, or a
// project that merges only fast-forward and wants a rebase.
func mrNeedsRebase(m MergeRequest) bool {
	switch m.DetailedMergeStatus {
	case "conflict", "need_rebase":
		return true
	}
	return m.HasConflicts
}

// mrAssignedPending is the handoff gate: is one of the open merge requests
// ASSIGNED to the bot waiting for it? Merge requests the bot opened itself are
// left to the author gate (mrReviewPending), otherwise an author that assigns
// its own merge request would be woken by both. "Waiting" means the last human
// note is not the bot's own — a handoff without any comment counts, because
// the assignment itself is the request. The signature carries the newest note
// id, so the agent is woken once per new state, not on every tick.
//
// Under a shared identity (several roles behind one GitLab account) "not the
// bot's own" cannot be decided; such an organization should not use this kind,
// as with "review".
func mrAssignedPending(ctx context.Context, gc *Client) ([]target.WorkEntry, error) {
	me, err := gc.CurrentUser(ctx)
	if err != nil {
		return nil, err
	}
	mrs, err := gc.ListAssignedMergeRequests(ctx)
	if err != nil {
		return nil, err
	}
	var waiting []target.WorkEntry
	for _, m := range mrs {
		if m.Author.Username == me.Username || !projectInScope(m.ProjectID, mrProjectPath(m)) {
			continue
		}
		p, err := gc.ListMRNotes(ctx, m.ProjectID, m.IID, notesWindowInternal, 1)
		if err != nil {
			return nil, err
		}
		if !lastHumanNoteIsMine(p.Notes, me.Username) {
			waiting = append(waiting, threadSig("mra", m.ProjectID, m.IID, p.Notes))
		}
	}
	return waiting, nil
}

// mrReviewAssignedPending is the mirror image of mrReviewPending from the
// reviewer's point of view: is one of the open merge requests in which the bot
// is entered as REVIEWER waiting for its review? That would carry the review
// loop for a QA/test agent without a webhook, gated through
// nur-wenn: gitlab:review — currently unused: no agent's HEARTBEAT.md in this
// organization references "review"/"reviews" (reviewer assignment needs a
// distinct identity per role, and this organization assigns none — see
// mrReviewPending; the shared account is now kept OFF the reviewer field
// entirely, see ACCESS.md notes on ditscheridou).
//
// Kept unchanged for the day a per-role identity exists. The shared account is
// deliberately not assigned as reviewer today, so changing this dormant path
// to level detection would only plant a review loop for future callers. Before
// enabling nur-wenn: gitlab:review under a shared identity, it needs a durable
// per-agent reviewed-head marker.
func mrReviewAssignedPending(ctx context.Context, gc *Client) ([]target.WorkEntry, error) {
	me, err := gc.CurrentUser(ctx)
	if err != nil {
		return nil, err
	}
	mrs, err := gc.ListReviewMergeRequests(ctx, me.Username)
	if err != nil {
		return nil, err
	}
	var waiting []target.WorkEntry
	for _, m := range mrs {
		if !projectInScope(m.ProjectID, mrProjectPath(m)) {
			continue
		}
		p, err := gc.ListMRNotes(ctx, m.ProjectID, m.IID, notesWindowInternal, 1)
		if err != nil {
			return nil, err
		}
		if !lastHumanNoteIsMine(p.Notes, me.Username) {
			waiting = append(waiting, threadSig("mr", m.ProjectID, m.IID, p.Notes))
		}
	}
	return waiting, nil
}

// ActionSubject: public comments (internal=false) are a guard-rail subject of
// their own that can be ruled more sharply — analogous to zammad:reply_external.
func (System) ActionSubject(action string, params json.RawMessage) string {
	if action == "comment" {
		var p struct {
			Internal *bool `json:"internal"`
		}
		json.Unmarshal(params, &p)
		if p.Internal != nil && !*p.Internal {
			return "gitlab:comment_external"
		}
		return "gitlab:comment_internal"
	}
	return "gitlab:" + action
}

// mergeBlockedReason is the merge gate: it returns the reason why this MR must
// NOT be merged by the agent — empty means the way is clear. Fail-closed
// throughout: what cannot be established (approval state not readable, pipeline
// missing) counts as a reason against, never for. The four conditions are the
// ones the QA agent cannot judge from its own run:
//
//   - the MR is open and free of conflicts,
//   - every blocking discussion is resolved,
//   - the head pipeline has passed,
//   - the agent's OWN approval is on record.
//
// The last one is what keeps a developer agent from merging its own work: in
// GitLab nobody can approve their own MR, so an author does not get past this
// point, unless every commit in the MR already arrived through a merged MR
// (unreviewedCommitReason) — a promotion, not their own work. That is quite
// apart from the tool assignment (ACCESS.md tools:) and the guard-rail subject
// gitlab:merge_mr, with which the merge can additionally be denied or put
// behind an approval gate for the whole organization.
func mergeBlockedReason(ctx context.Context, gc *Client, projectID int, mr MergeRequestDetail) string {
	if reason := mergePreflightReason(mr); reason != "" {
		return reason
	}
	if reason := pipelineGapReason(mr); reason != "" {
		return reason
	}
	return approvalGapReason(ctx, gc, projectID, mr)
}

// mergePreflightReason checks the merge conditions that remain invalid even
// when a running pipeline later turns green. Auto-merge may wait for CI, but
// it must not hide an actionable conflict, discussion, or state error.
func mergePreflightReason(mr MergeRequestDetail) string {
	if mr.State != "opened" {
		return fmt.Sprintf("the merge request is not open (state %q)", mr.State)
	}
	if mr.SHA == "" {
		return "GitLab reports no head commit (sha) — without it the reviewed state cannot be pinned"
	}
	if mr.HasConflicts {
		return "the merge request has conflicts with the target branch"
	}
	if !mr.BlockingDiscussionsResolved {
		return "there are unresolved discussions on the merge request"
	}
	if s := mr.DetailedMergeStatus; s != "" && s != "mergeable" && !ciMergeStatuses[s] {
		return fmt.Sprintf("GitLab does not consider the merge request mergeable (detailed_merge_status %q)", s)
	}
	return ""
}

// ciMergeStatuses are the detailed_merge_status values that say nothing more
// than "the pipeline". They belong to pipelineGapReason and NOT to the
// preflight, because they are exactly the state auto-merge exists for: a
// project with "pipelines must succeed" reports ci_still_running while the
// pipeline runs and ci_must_pass when it has to pass first — never
// "mergeable". Judging them in the preflight would make every MR that
// auto-merge is meant for fail before the pipeline branch is ever reached, and
// the whole path would be dead exactly where it is needed.
var ciMergeStatuses = map[string]bool{"ci_still_running": true, "ci_must_pass": true}

// pipelineGapReason is the one gate auto-merge is allowed to wait for.
func pipelineGapReason(mr MergeRequestDetail) string {
	if mr.HeadPipeline == nil {
		return "no pipeline has run on the head commit"
	}
	if mr.HeadPipeline.Status != "success" {
		return fmt.Sprintf("the pipeline of the head commit is not green (status %q)", mr.HeadPipeline.Status)
	}
	// Green head pipeline and GitLab is still waiting for CI: a required
	// pipeline other than this one, or a status GitLab has not recomputed yet.
	// An immediate merge would run into GitLab's refusal, and queuing is out of
	// the question too — nothing here is in motion any more.
	if ciMergeStatuses[mr.DetailedMergeStatus] {
		return fmt.Sprintf("GitLab is still waiting for a pipeline (detailed_merge_status %q) although the head pipeline is green",
			mr.DetailedMergeStatus)
	}
	return ""
}

// approvalGapReason checks only the approval half of mergeBlockedReason,
// independent of pipeline state — the auto-merge-on-green path below needs
// this BEFORE the pipeline has concluded, precisely so that queuing
// merge_when_pipeline_succeeds still requires the calling agent's own
// approval to already be on record. GitLab re-validates approvals itself at
// the moment the pipeline actually turns green, so this is belt-and-suspenders,
// not the only gate — but a merge_mr call that queues without ever having
// approved would otherwise read as if approval were optional here.
func approvalGapReason(ctx context.Context, gc *Client, projectID int, mr MergeRequestDetail) string {
	me, err := gc.CurrentUser(ctx)
	if err != nil || me.Username == "" {
		return "one's own user could not be established (fail-closed)"
	}
	approvals, err := gc.GetMRApprovals(ctx, projectID, mr.IID)
	if err != nil {
		return "the approval state could not be read (fail-closed): " + err.Error()
	}
	approvedByMe := approvals.UserHasApproved
	for _, a := range approvals.ApprovedBy {
		if a.User.Username == me.Username {
			approvedByMe = true
		}
	}
	if !approvedByMe {
		if mr.Author.Username != me.Username {
			return "your own approval is not on record — test first, then approve_mr, only then merge"
		}
		// The author cannot approve in GitLab, so for them the condition
		// above could never be met. It exists to keep an agent from merging
		// its own unreviewed work — and a promotion (integration → test) the
		// agent opened holds none: every commit in it already arrived through
		// a merged merge request. Only then does the missing approval not
		// block.
		if reason := unreviewedCommitReason(ctx, gc, projectID, mr); reason != "" {
			return "you are the author and cannot approve this merge request yourself, and " + reason
		}
	}
	if approvals.ApprovalsLeft > 0 {
		return fmt.Sprintf("the project still requires %d further approval(s)", approvals.ApprovalsLeft)
	}
	return ""
}

// unreviewedCommitReason answers whether a merge request brings a commit that
// did not reach its source branch through a merged merge request — the work
// nobody has reviewed yet. Empty means every commit was merged into the source
// branch by another merge request. Fail-closed: a read error, an empty list or
// a full page (there may be more) is a reason.
func unreviewedCommitReason(ctx context.Context, gc *Client, projectID int, mr MergeRequestDetail) string {
	commits, err := gc.ListMRCommits(ctx, projectID, mr.IID)
	if err != nil {
		return "its commits could not be read (fail-closed): " + err.Error()
	}
	if len(commits) == 0 {
		return "GitLab lists no commits for it (fail-closed)"
	}
	if len(commits) >= mrCommitsPage {
		return fmt.Sprintf("it holds %d or more commits, too many to check that each was merged before (fail-closed)", mrCommitsPage)
	}
	for _, c := range commits {
		mrs, err := gc.CommitMergeRequests(ctx, projectID, c.ID)
		if err != nil {
			return fmt.Sprintf("the merge requests of commit %s could not be read (fail-closed): %v", c.ShortID, err)
		}
		reviewed := false
		for _, m := range mrs {
			if m.IID != mr.IID && m.State == "merged" && m.TargetBranch == mr.SourceBranch {
				reviewed = true
				break
			}
		}
		if !reviewed {
			return fmt.Sprintf("commit %s (%q) did not reach %s through a merged merge request — that is unreviewed work, "+
				"and its author does not merge it", c.ShortID, c.Title, mr.SourceBranch)
		}
	}
	return ""
}

// pipelineInProgress reports whether a pipeline status is still on its way to
// a result — as opposed to already failed/canceled/skipped, where waiting
// longer changes nothing.
func pipelineInProgress(status string) bool {
	switch status {
	case "created", "waiting_for_resource", "preparing", "pending", "running", "scheduled":
		return true
	default:
		return false
	}
}

// isDuplicateComment is the server-side brake against comment loops: if the new
// comment body is identical to the bot's most recent OWN (non-system) comment,
// it is not posted again. Fail-open: if the who-am-I check goes wrong, the
// comment is posted as usual (no legitimate comment should be blocked). Only
// the repetition of one's own last comment is suppressed.
func isDuplicateComment(ctx context.Context, gc *Client, notes []Note, body string) bool {
	me, err := gc.CurrentUser(ctx)
	if err != nil || me.Username == "" {
		return false
	}
	var lastOwn, lastAt string
	for _, n := range notes {
		if n.System || n.Author.Username != me.Username {
			continue
		}
		if n.CreatedAt >= lastAt { // ISO8601 sorts lexicographically
			lastAt, lastOwn = n.CreatedAt, n.Body
		}
	}
	return lastOwn != "" && strings.TrimSpace(lastOwn) == strings.TrimSpace(body)
}

// notesBodyMax caps a SINGLE comment in the agent-facing answer. On threads
// that take a daily report the length per entry is the cost driver, not the
// number: three reports of 12k characters each outweigh twenty short comments.
// Whoever needs the full text fetches it with get_note — that is one turn, and
// deliberate.
const notesBodyMax = 4000

// cutBody shortens an over-long comment and says so. Counted in CHARACTERS, not
// bytes: a German daily report carries umlauts, and in UTF-8 each of them takes
// two bytes — measured in bytes the cut would bite at around 2000 characters for
// one text and at 4000 for another, and the stated figure would not match what
// the prompt promises.
func cutBody(n Note) Note {
	zeichen := utf8.RuneCountInString(n.Body)
	if zeichen <= notesBodyMax {
		return n
	}
	n.BodyChars, n.BodyTruncated = zeichen, true
	n.Body = string([]rune(n.Body)[:notesBodyMax]) + "\n\n[… cut off — full text with get_note …]"
	return n
}

func kommentarZahl(n int) string {
	if n == 1 {
		return "1 comment"
	}
	return fmt.Sprintf("%d comments", n)
}

// notesResult is the answer of list_notes/list_mr_notes: the window plus the
// statement of how it relates to the whole. The reason for the shape is a bug
// report from production — the plain array said nothing about the thread being
// longer than what was in it, and an agent cannot tell a full page from a
// complete history.
func notesResult(p NotesPage, limit int, action, idFeld string, projectID, iid int) map[string]any {
	notes := make([]Note, 0, len(p.Notes))
	for _, n := range p.Notes {
		notes = append(notes, cutBody(n))
	}
	// limit belongs in the answer: page counts in windows of this size, so
	// whoever pages on without it lands somewhere else than they think.
	res := map[string]any{"notes": notes, "page": p.Page, "limit": limit, "has_more": p.HasMore}
	if p.Total >= 0 {
		res["total"] = p.Total
	}
	// weiter builds the follow-up call — WITH limit, because page and limit only
	// mean anything together: whoever fetched 100 and then follows a hint without
	// limit gets window 21–40 of a 20-page grid, i.e. comments they already have,
	// while everything in between silently falls through.
	weiter := func(page int) string {
		return fmt.Sprintf("%s {\"project_id\":%d,\"%s\":%d,\"limit\":%d,\"page\":%d}",
			action, projectID, idFeld, iid, limit, page)
	}
	// The window is described counted from the NEWEST comment, because that is
	// where it sits: page 1 is the current state of the thread, every further
	// page one step further into the past.
	von, bis := (p.Page-1)*limit+1, (p.Page-1)*limit+len(p.Notes)
	switch {
	case len(p.Notes) == 0 && p.Page > 1:
		// Paged past the end. Saying "0 comments (older, 161–160)" here would send
		// the agent off leafing further backwards.
		res["window"] = fmt.Sprintf("empty — page %d lies behind the end of the thread", p.Page)
		res["truncated"] = true
		res["hint"] = "the thread is shorter than this page. " + weiter(1) + " fetches the current state"
		return res
	case p.Page == 1 && !p.HasMore:
		res["window"] = fmt.Sprintf("complete thread, %s", kommentarZahl(len(p.Notes)))
	case p.Page == 1:
		res["window"] = fmt.Sprintf("newest %s", kommentarZahl(len(p.Notes)))
	default:
		res["window"] = fmt.Sprintf("%s (older, %d–%d counted from the newest)", kommentarZahl(len(p.Notes)), von, bis)
	}
	if p.Total >= 0 && (p.HasMore || p.Page > 1) {
		res["window"] = fmt.Sprintf("%s of %d", res["window"], p.Total)
	}
	if p.HasMore || p.Page > 1 {
		res["truncated"] = true
		switch {
		case p.HasMore:
			res["hint"] = "this is NOT the whole thread. " + weiter(p.Page+1) +
				" goes one window further back; a larger limit (max 100) enlarges the window"
		default:
			res["hint"] = "this is NOT the whole thread — nothing older follows; " + weiter(p.Page-1) +
				" holds the newer comments"
		}
	}
	return res
}

// aktionsParams is the union of all parameters any GitLab action needs. One
// shared struct instead of one per action: the agent sends a flat JSON object,
// and whatever is missing from it simply stays empty — that is the interface to
// the model, not the shape we would wish for.
type aktionsParams struct {
	ProjectID  int    `json:"project_id"`
	IssueIID   int    `json:"issue_iid"`
	MRIID      int    `json:"mr_iid"`
	PipelineID int    `json:"pipeline_id"`
	JobID      int    `json:"job_id"`
	Body       string `json:"body"`
	Internal   *bool  `json:"internal"`
	State      string `json:"state"`
	Note       string `json:"note"`
	Labels     string `json:"labels"`
	Search     string `json:"search"`
	Milestone  string `json:"milestone"`
	Ref        string `json:"ref"`
	Assigned   bool   `json:"assigned"`
	// The milestone actions. MilestoneID is the GLOBAL id (the "id" field of a
	// milestone, not its "iid" — see the note on the Milestone type); Milestone
	// above doubles as the title, which is what an agent usually has to hand.
	// Detach is the explicit "into no milestone": without it, an omitted
	// milestone would have to mean both "leave it alone" and "take it off",
	// and an agent that simply forgot the field would silently unfile a ticket.
	MilestoneID   int    `json:"milestone_id"`
	Detach        bool   `json:"detach"`
	DueDate       string `json:"due_date"`
	StartDate     string `json:"start_date"`
	IncludeParent bool   `json:"include_parent"`
	// set_labels works additively/subtractively instead of overwriting the
	// whole list — otherwise every state change takes the subject-matter labels
	// along with it.
	AddLabels    []string `json:"add_labels"`
	RemoveLabels []string `json:"remove_labels"`
	Path         string   `json:"path"`
	FilePath     string   `json:"file_path"`
	// Offset ist die Stelle, ab der read_file liest. Es gibt ihn, weil das
	// Abschneiden bei 512 kB zwar sauber gemeldet wird ("truncated": true),
	// aber keinen Weg ließ, den Rest zu holen: composer.lock mit 598.917 Bytes
	// kam unbrauchbar an, und wer "truncated" nicht prüft, baut mit einer
	// halben Sperrdatei.
	Offset    int    `json:"offset"`
	URL       string `json:"url"`
	Recursive bool   `json:"recursive"`
	Sha       string `json:"sha"`
	Since     string `json:"since"`
	Target    string `json:"target_branch"`
	Username  string `json:"username"`
	// The developer workflow: commit + create_merge_request.
	Branch       string   `json:"branch"`
	StartBranch  string   `json:"start_branch"`
	Message      string   `json:"message"`
	CheckoutPath string   `json:"checkout_path"`
	Files        []string `json:"files"`
	Deleted      []string `json:"deleted"`
	SourceBranch string   `json:"source_branch"`
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	Assignee     string   `json:"assignee"`
	Reviewer     string   `json:"reviewer"`
	// KeepSourceBranch exempts a long-lived source branch from the removal
	// that create_merge_request and merge_mr otherwise do: a merge request
	// from an integration branch into a test branch must not delete the
	// integration branch. Phrased as "keep" so the omitted field keeps the
	// default, which is right for feature branches.
	KeepSourceBranch bool `json:"keep_source_branch"`
	// The comment window: limit is the number of comments per call, page counts
	// backwards into the history (1 = the newest window), note_id fetches a
	// single comment in full.
	Limit  int `json:"limit"`
	Page   int `json:"page"`
	NoteID int `json:"note_id"`
	// TodoID is the id of a GitLab to-do (list_todos), for mark_todo_done.
	TodoID int `json:"todo_id"`
}

// aktion carries out ONE GitLab action. Formerly each of them lay as a case in
// a 300-line switch; taking on one more action meant touching that function.
// Now each is readable on its own and the dispatch is a table.
type aktion func(ctx context.Context, gc *Client, in aktionsParams) (any, error)

// aktionen is the dispatch: a name from the daemon protocol onto its execution.
// Whoever looks for an action reads one name here and jumps to one place
// instead of scrolling through its neighbours.
var aktionen = map[string]aktion{
	"list_projects": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		ps, err := gc.ListProjects(ctx)
		if err != nil {
			return nil, err
		}
		out := []Project{}
		for _, p := range ps {
			if projectInScope(p.ID, p.PathWithNamespace) {
				out = append(out, p)
			}
		}
		return out, nil
	},
	"list_issues": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		issues, err := gc.ListIssuesWhere(ctx, in.ProjectID, IssueFilter{
			State: in.State, Labels: in.Labels, Search: in.Search, Milestone: in.Milestone,
			Assigned: in.Assigned, Assignee: in.Assignee,
		})
		if err != nil {
			return nil, err
		}
		out := []Issue{}
		for _, i := range issues {
			if projectInScope(i.ProjectID, issueProjectPath(i)) {
				out = append(out, abridgeIssue(i))
			}
		}
		return out, nil
	},
	"get_issue": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		return gc.GetIssue(ctx, in.ProjectID, in.IssueIID)
	},
	"download_upload": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || strings.TrimSpace(in.URL) == "" {
			return nil, fmt.Errorf("project_id or url missing")
		}
		return DownloadUploadToSandbox(ctx, gc, in.ProjectID, in.URL, target.Workdir(ctx))
	},
	"upload": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || strings.TrimSpace(in.Path) == "" {
			return nil, fmt.Errorf("project_id or path missing")
		}
		return UploadFromSandbox(ctx, gc, in.ProjectID, in.Path, target.Workdir(ctx))
	},
	"checkout": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		return Checkout(ctx, gc, in.ProjectID, in.Ref, in.Path, target.Workdir(ctx))
	},
	"list_tree": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		return gc.ListTree(ctx, in.ProjectID, in.Path, in.Ref, in.Recursive)
	},
	"read_file": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.FilePath == "" {
			return nil, fmt.Errorf("project_id or file_path missing")
		}
		if in.Offset < 0 {
			return nil, fmt.Errorf("offset must not be negative")
		}
		content, truncated, err := gc.ReadFileFrom(ctx, in.ProjectID, in.FilePath, in.Ref, in.Offset)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"file_path": in.FilePath, "ref": in.Ref,
			"content": content, "truncated": truncated}
		if in.Offset > 0 {
			out["offset"] = in.Offset
		}
		// Die Stelle, an der das nächste Stück beginnt. Ohne sie müsste der
		// Agent die Länge selbst zusammenzählen — und genau dabei entsteht die
		// halbe Datei, gegen die das hier antritt.
		if truncated {
			out["next_offset"] = in.Offset + len(content)
		}
		return out, nil
	},
	"list_commits": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		return gc.ListCommits(ctx, in.ProjectID, in.Ref, in.Path, in.Since)
	},
	"get_commit": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.Sha == "" {
			return nil, fmt.Errorf("project_id or sha missing")
		}
		return gc.GetCommitDiff(ctx, in.ProjectID, in.Sha)
	},
	"list_merge_requests": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		return gc.ListMergeRequests(ctx, in.ProjectID, in.State, in.Search, in.Target, in.Milestone)
	},
	"get_merge_request": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.MRIID == 0 {
			return nil, fmt.Errorf("project_id or mr_iid missing")
		}
		return gc.GetMergeRequest(ctx, in.ProjectID, in.MRIID)
	},
	"list_mr_notes": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.MRIID == 0 {
			return nil, fmt.Errorf("project_id or mr_iid missing")
		}
		limit := notesLimit(in.Limit)
		p, err := gc.ListMRNotes(ctx, in.ProjectID, in.MRIID, limit, in.Page)
		if err != nil {
			return nil, err
		}
		return notesResult(p, limit, "list_mr_notes", "mr_iid", in.ProjectID, in.MRIID), nil
	},
	"comment_mr": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.MRIID == 0 || strings.TrimSpace(in.Body) == "" {
			return nil, fmt.Errorf("project_id, mr_iid or body missing")
		}
		if p, err := gc.ListMRNotes(ctx, in.ProjectID, in.MRIID, notesWindowInternal, 1); err == nil && isDuplicateComment(ctx, gc, p.Notes, in.Body) {
			return map[string]any{"skipped": "duplicate",
				"reason": "identical to your own last comment — not posted again"}, nil
		}
		return gc.CommentMR(ctx, in.ProjectID, in.MRIID, in.Body)
	},
	"set_reviewer": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.MRIID == 0 {
			return nil, fmt.Errorf("project_id or mr_iid missing")
		}
		u, err := gc.LookupUser(ctx, in.Username)
		if err != nil {
			return nil, err
		}
		if _, err := gc.SetMRReviewer(ctx, in.ProjectID, in.MRIID, []int{u.ID}); err != nil {
			return nil, err
		}
		return map[string]any{"reviewer": u.Username, "user_id": u.ID}, nil
	},
	"list_todos": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		todos, err := gc.ListPendingTodos(ctx)
		if err != nil {
			return nil, err
		}
		out := todos[:0]
		for _, t := range todos {
			if t.Project == nil || projectInScope(t.Project.ID, t.Project.PathWithNamespace) {
				out = append(out, t)
			}
		}
		return out, nil
	},
	"mark_todo_done": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.TodoID == 0 {
			return nil, fmt.Errorf("todo_id missing")
		}
		t, err := gc.MarkTodoDone(ctx, in.TodoID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"todo_id": t.ID, "state": t.State}, nil
	},
	"approve_mr": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.MRIID == 0 {
			return nil, fmt.Errorf("project_id or mr_iid missing")
		}
		already, err := gc.ApproveMR(ctx, in.ProjectID, in.MRIID)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"approved": true, "mr_iid": in.MRIID}
		if already {
			out["already_approved"] = true
		}
		return out, nil
	},
	"merge_mr": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.MRIID == 0 {
			return nil, fmt.Errorf("project_id or mr_iid missing")
		}
		mr, err := gc.GetMergeRequest(ctx, in.ProjectID, in.MRIID)
		if err != nil {
			return nil, err
		}
		if reason := mergePreflightReason(mr); reason != "" {
			return nil, fmt.Errorf("merge refused: %s — report the state per comment_mr and leave the merge to the human", reason)
		}
		if reason := pipelineGapReason(mr); reason != "" {
			if mr.HeadPipeline == nil || !pipelineInProgress(mr.HeadPipeline.Status) {
				return nil, fmt.Errorf("merge refused: %s — report the state per comment_mr and leave the merge to the human", reason)
			}
			// Preflight is clear and the pipeline is the only technical gate
			// still in motion. Approval must already be on record before Covey
			// asks GitLab to complete the merge later.
			if gapReason := approvalGapReason(ctx, gc, in.ProjectID, mr); gapReason != "" {
				return nil, fmt.Errorf("merge refused: %s — report the state per comment_mr and leave the merge to the human", gapReason)
			}
			queued, err := gc.SetAutoMerge(ctx, in.ProjectID, in.MRIID, mr.SHA, !in.KeepSourceBranch)
			if err != nil {
				return nil, err
			}
			// What GitLab answers decides, not what was asked for. If the
			// pipeline turned green between the read and this call, GitLab
			// merges right away instead of queuing — and if it neither queued
			// nor merged, the agent must not be told "done", or it hands in a
			// merge that never happens (the prompt tells it not to ask again).
			switch {
			case queued.State == "merged":
				return map[string]any{"merged": true, "mr_iid": in.MRIID, "sha": mr.SHA,
					"target_branch": queued.TargetBranch, "web_url": queued.WebURL}, nil
			case queued.MergeWhenPipelineSucceeds:
				return map[string]any{"queued_for_pipeline": true, "mr_iid": in.MRIID,
					"pipeline_status": mr.HeadPipeline.Status, "merge_when_pipeline_succeeds": true}, nil
			default:
				return nil, fmt.Errorf("merge refused: GitLab neither merged nor queued the merge request "+
					"(state %q, detailed_merge_status %q) — report the state per comment_mr and leave the merge to the human",
					queued.State, queued.DetailedMergeStatus)
			}
		}
		if reason := mergeBlockedReason(ctx, gc, in.ProjectID, mr); reason != "" {
			return nil, fmt.Errorf("merge refused: %s — report the state per comment_mr and leave the merge to the human", reason)
		}
		merged, err := gc.MergeMR(ctx, in.ProjectID, in.MRIID, mr.SHA, !in.KeepSourceBranch)
		if err != nil {
			return nil, err
		}
		return map[string]any{"merged": true, "mr_iid": in.MRIID, "sha": mr.SHA,
			"target_branch": merged.TargetBranch, "web_url": merged.WebURL}, nil
	},
	"list_pipelines": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		return gc.ListPipelines(ctx, in.ProjectID, in.Ref)
	},
	"list_pipeline_jobs": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.PipelineID == 0 {
			return nil, fmt.Errorf("project_id or pipeline_id missing")
		}
		return gc.ListPipelineJobs(ctx, in.ProjectID, in.PipelineID)
	},
	"retry_pipeline": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.PipelineID == 0 {
			return nil, fmt.Errorf("project_id or pipeline_id missing")
		}
		return gc.RetryPipeline(ctx, in.ProjectID, in.PipelineID)
	},
	"get_job_log": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.JobID == 0 {
			return nil, fmt.Errorf("project_id or job_id missing")
		}
		logText, truncated, err := gc.GetJobLog(ctx, in.ProjectID, in.JobID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"job_id": in.JobID, "log": logText, "truncated": truncated}, nil
	},
	"list_branches": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		return gc.ListBranches(ctx, in.ProjectID, in.Search)
	},
	"commit": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		return CommitFromCheckout(ctx, gc, in.ProjectID, in.Branch, in.StartBranch,
			in.Message, in.CheckoutPath, in.Files, in.Deleted, target.Workdir(ctx))
	},
	"create_merge_request": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || strings.TrimSpace(in.SourceBranch) == "" || strings.TrimSpace(in.Title) == "" {
			return nil, fmt.Errorf("project_id, source_branch or title missing")
		}
		targetBranch := strings.TrimSpace(in.Target)
		if targetBranch == "" {
			proj, err := gc.GetProject(ctx, in.ProjectID)
			if err != nil {
				return nil, err
			}
			targetBranch = proj.DefaultBranch
		}
		if in.SourceBranch == targetBranch {
			return nil, fmt.Errorf("source_branch and target_branch are identical (%q)", targetBranch)
		}
		// The assignee must be resolvable — an MR without a named human as its
		// recipient is not provided for here. If it is missing but the underlying
		// issue is named, the MR falls to that issue's REPORTER: whoever wrote the
		// need down decides on the merge. Entering the manager across the board
		// makes them the bottleneck for work they never asked for.
		assignee := strings.TrimSpace(in.Assignee)
		if assignee == "" && in.IssueIID != 0 {
			iss, err := gc.GetIssue(ctx, in.ProjectID, in.IssueIID)
			if err != nil {
				return nil, err
			}
			assignee = iss.Author.Username
		}
		if assignee == "" {
			return nil, fmt.Errorf("assignee missing — enter the GitLab username of the issue reporter (failing that, your manager) or pass issue_iid along")
		}
		u, err := gc.LookupUser(ctx, assignee)
		if err != nil {
			return nil, err
		}
		// reviewer is optional: if a QA/test agent is responsible, you enter it as
		// the reviewer (the assignee stays the manager). Without a reviewer the
		// assignee checks it itself — reviewer = assignee as before.
		reviewerID := u.ID
		if r := strings.TrimSpace(in.Reviewer); r != "" && r != assignee {
			ru, err := gc.LookupUser(ctx, r)
			if err != nil {
				return nil, err
			}
			reviewerID = ru.ID
		}
		return gc.CreateMergeRequest(ctx, in.ProjectID, in.SourceBranch, targetBranch,
			in.Title, in.Description, u.ID, reviewerID, !in.KeepSourceBranch)
	},
	"create_issue": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || strings.TrimSpace(in.Title) == "" {
			return nil, fmt.Errorf("project_id or title missing")
		}
		assigneeID := 0
		if a := strings.TrimSpace(in.Assignee); a != "" {
			u, err := gc.LookupUser(ctx, a)
			if err != nil {
				return nil, err
			}
			assigneeID = u.ID
		}
		milestoneID := 0
		if in.MilestoneID != 0 || strings.TrimSpace(in.Milestone) != "" {
			m, err := resolveMilestone(ctx, gc, in)
			if err != nil {
				return nil, err
			}
			milestoneID = m.ID
		}
		return gc.CreateIssue(ctx, in.ProjectID, in.Title, in.Description, in.Labels, assigneeID, milestoneID)
	},
	"list_notes": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.IssueIID == 0 {
			return nil, fmt.Errorf("project_id or issue_iid missing")
		}
		limit := notesLimit(in.Limit)
		p, err := gc.ListNotes(ctx, in.ProjectID, in.IssueIID, limit, in.Page)
		if err != nil {
			return nil, err
		}
		return notesResult(p, limit, "list_notes", "issue_iid", in.ProjectID, in.IssueIID), nil
	},
	"get_note": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 || in.NoteID == 0 {
			return nil, fmt.Errorf("project_id or note_id missing")
		}
		switch {
		case in.IssueIID != 0:
			return gc.GetIssueNote(ctx, in.ProjectID, in.IssueIID, in.NoteID)
		case in.MRIID != 0:
			return gc.GetMRNote(ctx, in.ProjectID, in.MRIID, in.NoteID)
		}
		return nil, fmt.Errorf("issue_iid or mr_iid missing")
	},
	"comment": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		internal := in.Internal == nil || *in.Internal
		if p, err := gc.ListNotes(ctx, in.ProjectID, in.IssueIID, notesWindowInternal, 1); err == nil && isDuplicateComment(ctx, gc, p.Notes, in.Body) {
			return map[string]any{"skipped": "duplicate",
				"reason": "identical to your own last comment — not posted again"}, nil
		}
		return gc.Comment(ctx, in.ProjectID, in.IssueIID, in.Body, internal)
	},
	"set_state": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.State == "" {
			return nil, fmt.Errorf("state missing")
		}
		switch {
		case in.IssueIID != 0:
			return nil, gc.SetState(ctx, in.ProjectID, in.IssueIID, in.State)
		case in.MRIID != 0:
			if err := gc.SetMRState(ctx, in.ProjectID, in.MRIID, in.State); err != nil {
				return nil, err
			}
			return map[string]any{"mr_iid": in.MRIID, "state": in.State}, nil
		default:
			return nil, fmt.Errorf("issue_iid or mr_iid missing")
		}
	},
	"assign": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		// Works on either an issue or a merge request, the way set_labels does
		// below: GitLab keeps them as two resources, so the target is whichever
		// id the caller supplied, and issue_iid wins if both arrive. Before, an
		// MR's assignee could be set exactly once — at create_merge_request —
		// and an agent that entered the wrong one could not take it back (#25).
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		if in.IssueIID == 0 && in.MRIID == 0 {
			return nil, fmt.Errorf("issue_iid or mr_iid missing")
		}
		u, err := gc.LookupUser(ctx, in.Username)
		if err != nil {
			return nil, err
		}
		if in.IssueIID != 0 {
			if err := gc.AssignIssue(ctx, in.ProjectID, in.IssueIID, []int{u.ID}); err != nil {
				return nil, err
			}
			return map[string]any{"issue_iid": in.IssueIID, "assigned_to": u.Username, "user_id": u.ID}, nil
		}
		mr, err := gc.AssignMR(ctx, in.ProjectID, in.MRIID, []int{u.ID})
		if err != nil {
			return nil, err
		}
		return map[string]any{"mr_iid": mr.IID, "assigned_to": u.Username, "user_id": u.ID}, nil
	},
	"set_labels": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		// Works on either an issue or a merge request — GitLab exposes labels
		// as two separate resources (there is no shared path), so the target
		// is whichever ID the caller actually supplied. issue_iid wins if an
		// agent somehow sends both, which should not happen in practice.
		switch {
		case in.ProjectID == 0:
			return nil, fmt.Errorf("project_id missing")
		case in.IssueIID != 0:
			iss, err := gc.SetLabels(ctx, in.ProjectID, in.IssueIID, in.AddLabels, in.RemoveLabels)
			if err != nil {
				return nil, err
			}
			return map[string]any{"issue_iid": iss.IID, "labels": iss.Labels}, nil
		case in.MRIID != 0:
			mr, err := gc.SetMRLabels(ctx, in.ProjectID, in.MRIID, in.AddLabels, in.RemoveLabels)
			if err != nil {
				return nil, err
			}
			return map[string]any{"mr_iid": mr.IID, "labels": mr.Labels}, nil
		default:
			return nil, fmt.Errorf("issue_iid or mr_iid missing")
		}
	},
	"escalate": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		note := in.Note
		if note == "" {
			note = "Escalated by a Covey agent."
		}
		return nil, gc.Escalate(ctx, in.ProjectID, in.IssueIID, note)
	},
	"list_milestones": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		ms, err := gc.ListMilestones(ctx, in.ProjectID, in.State, in.Search, in.IncludeParent)
		if err != nil {
			return nil, err
		}
		if ms == nil {
			ms = []Milestone{}
		}
		return ms, nil
	},
	"get_milestone": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		return resolveMilestone(ctx, gc, in)
	},
	"create_milestone": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		return gc.CreateMilestone(ctx, in.ProjectID, in.Title, in.Description, in.DueDate, in.StartDate)
	},
	"update_milestone": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		m, err := resolveMilestone(ctx, gc, in)
		if err != nil {
			return nil, err
		}
		if m.GroupID != 0 {
			return nil, fmt.Errorf("milestone %q (id %d) belongs to a group, not to project %d — "+
				"a group milestone can only be changed in the group; from here you can attach items to it, not edit it",
				m.Title, m.ID, in.ProjectID)
		}
		// The title is the identifier the agent resolved by, so it must not
		// double as the new title: update_milestone {"milestone":"X"} would
		// otherwise mean "rename X to X". Renaming goes through milestone_id.
		edit := MilestoneEdit{Description: in.Description, DueDate: in.DueDate,
			StartDate: in.StartDate, State: in.State}
		if in.MilestoneID != 0 {
			edit.Title = in.Title
		} else if strings.TrimSpace(in.Title) != "" {
			return nil, fmt.Errorf("renaming needs milestone_id — with only a title given, " +
				"the plugin cannot tell which milestone you mean and what you want it called")
		}
		return gc.UpdateMilestone(ctx, in.ProjectID, m.ID, edit)
	},
	"set_milestone": func(ctx context.Context, gc *Client, in aktionsParams) (any, error) {
		if in.ProjectID == 0 {
			return nil, fmt.Errorf("project_id missing")
		}
		if in.IssueIID == 0 && in.MRIID == 0 {
			return nil, fmt.Errorf("issue_iid or mr_iid missing")
		}
		if in.IssueIID != 0 && in.MRIID != 0 {
			return nil, fmt.Errorf("give issue_iid OR mr_iid, not both")
		}
		// 0 is GitLab's "no milestone" — reached only through detach, never by
		// leaving the field out. Detach TOGETHER with a milestone is refused
		// rather than resolved one way: the two say opposite things, and
		// letting detach win would hand the agent the destructive one of the
		// two silently — the very thing the flag exists to prevent.
		if in.Detach && (in.MilestoneID != 0 || strings.TrimSpace(in.Milestone) != "") {
			return nil, fmt.Errorf("detach removes the milestone — do not give one as well; " +
				"drop detach to attach, drop the milestone to remove it")
		}
		milestoneID := 0
		if !in.Detach {
			m, err := resolveMilestone(ctx, gc, in)
			if err != nil {
				return nil, err
			}
			milestoneID = m.ID
		}
		if in.MRIID != 0 {
			return gc.SetMRMilestone(ctx, in.ProjectID, in.MRIID, milestoneID)
		}
		return gc.SetIssueMilestone(ctx, in.ProjectID, in.IssueIID, milestoneID)
	},
}

// resolveMilestone turns whatever the agent gave — a numeric milestone_id or a
// title — into the milestone. Both are accepted because the two halves of an
// agent's world disagree: its brief and list_issues speak titles, while
// everything GitLab writes needs the id.
//
// Giving BOTH is refused rather than silently ranked. A precedence rule would
// mean that update_milestone {"milestone_id":77,"milestone":"Altlasten"}
// quietly edits milestone 77 while the agent believes it named "Altlasten" —
// and nothing in the answer would tell it otherwise, because an agent that
// thinks it acted on a title has no reason to read the title back.
func resolveMilestone(ctx context.Context, gc *Client, in aktionsParams) (Milestone, error) {
	if in.ProjectID == 0 {
		return Milestone{}, fmt.Errorf("project_id missing")
	}
	title := strings.TrimSpace(in.Milestone)
	switch {
	case in.MilestoneID != 0 && title != "":
		return Milestone{}, fmt.Errorf("give milestone (the title) OR milestone_id, not both — "+
			"milestone_id %d and title %q may name different milestones", in.MilestoneID, title)
	case in.MilestoneID != 0:
		return gc.MilestoneByID(ctx, in.ProjectID, in.MilestoneID)
	case title != "":
		return gc.FindMilestone(ctx, in.ProjectID, title)
	}
	return Milestone{}, fmt.Errorf("milestone (the title) or milestone_id missing")
}

func (System) Execute(ctx context.Context, action string, params json.RawMessage, cred target.Credential) (any, error) {
	fn, ok := aktionen[action]
	if !ok {
		return nil, fmt.Errorf("unknown action %q", strings.TrimSpace(action))
	}
	var in aktionsParams
	if err := json.Unmarshal(params, &in); err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}
	return fn(ctx, NewClient(cred.BaseURL, cred.Token), in)
}

// The prompt doc in four blocks. Split by SCOPE, not rewritten: an agent reads
// the same wording it always did, only the parts its ACCESS.md does not cover
// fall away. That matters because the doc sits in the context of every turn —
// the reviewer block alone is around 900 tokens, and a developer agent without
// the merge scope carried it along on every one of its turns without ever being
// able to act on it.
//
// The boundaries follow the granted permissions: writing developer actions and
// the developer playbook need write, the QA/reviewer playbook needs merge. The
// action catalogue and the rules for bug reports apply to everyone.
func (System) PromptDoc() string {
	return promptDocActions + promptDocDeveloper + promptDocMilestones + promptDocIssues + promptDocReviewer
}

// PromptDocForScopes (target.ScopedDocSystem) narrows the doc to the scopes
// granted in ACCESS.md. Fail-open: without scopes the full doc stands — a
// missing entry must not silently take capabilities away from an agent.
func (System) PromptDocForScopes(scopes []string) string {
	if len(scopes) == 0 {
		return System{}.PromptDoc()
	}
	granted := make(map[string]bool, len(scopes))
	for _, s := range scopes {
		granted[strings.ToLower(strings.TrimSpace(s))] = true
	}
	doc := promptDocActions
	if granted["write"] {
		doc += promptDocDeveloper + promptDocMilestones
	}
	doc += promptDocIssues
	if granted["merge"] {
		doc += promptDocReviewer
	}
	return doc
}

const promptDocActions = `Available GitLab actions: list_projects {}, list_issues {"project_id":N,"state":"opened"|"closed"|"all","labels":"...","search":"...","milestone":"...","assigned":true|false,"assignee":"username"}
   (all fields optional; without project_id all the issues visible to you; assigned=true only the ones assigned
   to your bot user — use that when your playbook only provides for assigned issues; assignee only the ones
   assigned to that GitLab user (someone else's queue, e.g. your manager's); milestone is the
   TITLE of the milestone exactly as in GitLab and is the most reliable filter when your assignment hangs off an
   engagement — every issue carries its milestone back in the field "milestone").
   CAUTION: list_issues returns at most 100 hits and does NOT tell you that it truncated. If you get exactly
   100 back, the list is probably incomplete — narrow it further with project_id, milestone, labels or
   state instead of taking it for complete, get_issue {"project_id":N,"issue_iid":N},
   download_upload {"project_id":N,"url":"/uploads/<secret>/<file>.png"} — loads an upload attached to an issue/MR
   (a screenshot, an image) into your sandbox and returns the local path; then look at it with the read tool
   (vision). IMPORTANT: if an issue description or a comment contains an image attachment — in the Markdown syntax
   ![...](/uploads/<32-hex-secret>/<file>) — you can NOT derive the image from the text. ALWAYS download it first
   with download_upload and LOOK AT IT (Read) before you take a screenshot/an image into account in your analysis;
   pass in "url" the reference exactly as it stands between the brackets in the Markdown.
   upload {"project_id":N,"path":"browser/shot.png"} — uploads a file from your sandbox (e.g. a browser
   screenshot) to the project and returns a Markdown reference (the field "markdown", e.g. ![shot](/uploads/<secret>/shot.png)).
   You build that reference into the comment_mr body so that the screenshot is visible directly in the merge request — that
   is how you support a UI behaviour or a defect with a picture, not only with words.
   checkout {"project_id":N,"ref":"branch|tag|sha (optional, default: the default branch)","path":"subdirectory (optional)"} —
   loads the project's source into your sandbox and returns the repository root in "path". ONE checkout without
   "path" is the normal case and gets you the whole project. Only if that fails on the repo size do you fetch
   subdirectories with "path": they land at their upstream place UNDER the same root and grow into one working
   tree, so fetch everything the project needs to build BEFORE you start working — every checkout redraws the
   baseline commit. Do not check a repository out subdirectory by subdirectory as a matter of course; each call
   costs you a turn, and half a project builds and tests as badly as none. If you only want to READ, do without
   a checkout entirely:
   list_tree {"project_id":N,"path":"...","ref":"...","recursive":true|false} lists the repository tree (max. 100 entries —
   narrow it with path), read_file {"project_id":N,"file_path":"path/to/file","ref":"...","offset":0} reads a single file
   (512 kB at a time; if "truncated" is true, fetch the rest with "offset": <next_offset> — a lock file read
   only halfway builds a project that nobody can reproduce),
   create_issue {"project_id":N,"title":"...","description":"... (Markdown)","labels":"bug,intake (optional)","assignee":"gitlab-username (optional)","milestone":"Title (optional, or milestone_id:N)"} —
   files a NEW ticket; use it to turn a bug report that does NOT come from GitLab (reported by email, say) into a
   traceable issue. It needs a project_id — if you do not know the target project for certain, DO NOT GUESS:
   ask the reporter which project the fault belongs to (list_projects shows you the projects available to you),
   and only file the ticket once the project is settled,
   list_notes {"project_id":N,"issue_iid":N,"limit":N (optional, default 20, max 100),"page":N (optional)} —
   returns the NEWEST comments of the ticket, not all of them. The answer says in "window"/"total"/"has_more" how it
   relates to the whole; if "truncated" is set, page=2 fetches the next-older window (page=3 the one before that).
   For long-running tickets that is normal — take the current state from page 1 and only page back when you really
   need the earlier history. Comments longer than 4000 characters arrive cut off ("body_truncated":true);
   get_note {"project_id":N,"issue_iid":N|"mr_iid":N,"note_id":N} fetches such a comment in full,
   comment {"project_id":N,"issue_iid":N,"body":"...","internal":true|false}
   (a comment identical to your own last one is NOT posted again — the answer {"skipped":"duplicate"} is not an error but the loop protection),
   set_state {"project_id":N,"issue_iid":N|"mr_iid":N,"state":"close"|"reopen"} — works on an issue OR a merge request
   (whichever id you give); closing an MR this way is NOT a merge, use it for one that is superseded/redundant/withdrawn
   and was never meant to land, escalate {"project_id":N,"issue_iid":N,"note":"..."},
   assign {"project_id":N,"issue_iid":N | "mr_iid":N,"username":"gitlab-username"} assigns an issue OR a merge
   request to somebody and REPLACES whoever was entered — after a fix, for instance, to the team member responsible
   for testing according to the team directory; take the GitLab user name exactly from the section
   "Team (human employees)" of your prompt and explain the handover in a comment,
   set_labels {"project_id":N,"issue_iid":N,"add_labels":["…"],"remove_labels":["…"]} sets and removes labels on an
   EXISTING issue without touching the others (give at least one of the two lists; the answer contains the
   label state reached). Give "mr_iid" instead of "issue_iid" to do the exact same thing on a merge request
   — issues and merge requests are separate GitLab resources with separate label endpoints, but this one action
   covers both; give exactly one of the two IDs, never both. This is the action behind every label-driven handoff
   between agents on a merge request (needs-arch-review, ready-for-qa, qa-passed/qa-failed, security-veto) — there
   is no separate MR-labels action to look for. That is how you maintain an item's working state visibly on the
   board — state and change in the same step: when passing it on, remove the old state label and set the new one,
   never only add, or an issue/MR ends up carrying three contradictory states. The subject-matter labels
   (component, type) you do not touch. IMPORTANT: a label that does not yet exist in the project is created
   SILENTLY by GitLab when set — a typo ("in_progress" instead of "in-progress") therefore produces a permanent
   project label nobody clears away. Take the state names character for character from your playbook and invent
   no variants. Every label is its own list entry; an entry with a comma in it is refused,
   list_branches {"project_id":N,"search":"..."} lists branches (the default branch is marked — do not guess branch names),
   list_commits {"project_id":N,"ref":"...","path":"file/or/directory","since":"ISO date"} lists the commit history
   (all filters optional), get_commit {"project_id":N,"sha":"..."} returns a commit's diff,
   list_merge_requests {"project_id":N,"state":"opened"|"merged"|"closed"|"all","search":"...","target_branch":"...","milestone":"..."}
   (milestone is the milestone TITLE, exactly as with list_issues — that is how you see the merge requests of a
   whole undertaking instead of matching them by hand),
   list_milestones {"project_id":N,"state":"active"|"closed"|"all","search":"...","include_parent":true|false} lists the
   milestones of a project — the undertakings issues and merge requests hang off. include_parent also takes the
   milestones of the parent GROUP along (a group milestone spans several projects and is otherwise invisible here),
   get_milestone {"project_id":N,"milestone":"Title"} or {"project_id":N,"milestone_id":N} returns a single one with
   its dates and state. NOTE the two numbers a milestone carries: "id" is the one every other action wants,
   "iid" is only its number within the project. Where a milestone_id is asked for, it is always the "id",
   get_merge_request {"project_id":N,"mr_iid":N} returns a single MR with its review state (detailed_merge_status,
   has_conflicts) and CI result (head_pipeline), list_mr_notes {"project_id":N,"mr_iid":N,"limit":N,"page":N} an MR's
   discussion state (review comments) — windowed exactly like list_notes,
   comment_mr {"project_id":N,"mr_iid":N,"body":"..."} answers in the review dialogue,
   set_reviewer {"project_id":N,"mr_iid":N,"username":"gitlab-username"} enters a reviewer on an existing MR —
   as a developer you hand the MR over to the QA/test agent from the team directory with it, for instance; explain the
   handover in a comment_mr, approve_mr {"project_id":N,"mr_iid":N} formally approves an MR (as reviewer/QA — the green
   signal after a completed acceptance),
   merge_mr {"project_id":N,"mr_iid":N,"keep_source_branch":true (optional)} merges the merge request and removes the
   source branch — unless keep_source_branch is set, which you do when the source is a long-lived branch (a merge
   request that carries an integration branch into a test branch, say) rather than a feature branch. Only for the
   REVIEWER after their own acceptance, never for the author of the MR — and only if your ACCESS.md carries the tool.
   One exception to the author rule: a merge request you opened only to carry already merged work onward (an
   integration branch into a test branch) — every commit in it reached the source branch through a merged merge
   request. GitLab does not let you approve it, and merge_mr does not ask you to; it checks the commits itself.
   The action checks fail-closed before merging: MR open and free of conflicts, every blocking discussion resolved,
   pipeline of the head commit green, your OWN approval on record. If one of them does not hold, it refuses with the
   reason instead of merging — write that reason per comment_mr and leave the merge to the human. EXCEPTION: if the
   ONLY thing not holding is the pipeline (still running, not failed) and your own approval already IS on record, it
   does not refuse — it queues GitLab's own auto-merge instead ({"queued_for_pipeline":true,"pipeline_status":"..."}).
   GitLab completes the merge itself the moment that pipeline turns green (re-checking every condition again then,
   not trusting this moment); nothing more to do, no need to call merge_mr again once it is queued. Read the answer
   rather than assuming it: {"merged":true} means the pipeline had just turned green and it is already done, and a
   refusal stays a refusal to be reported per comment_mr. Merged is exactly
   the commit you saw (sha); if a new commit has arrived in the meantime, GitLab refuses — then test again,

   list_pipelines {"project_id":N,"ref":"branch (optional)"} lists CI runs — use it after every push to check whether your
   branch's pipeline is green. If it is RED, diagnose it yourself instead of guessing or asking:
   list_pipeline_jobs {"project_id":N,"pipeline_id":N} shows the jobs with their status, get_job_log {"project_id":N,"job_id":N}
   returns the end of the failed job's log — fix the cause, commit again, check the pipeline again.
   If a job fails on infrastructure (a missing runner, a registry down, missing repo access), that belongs in the MR
   comment as a finding. If such an external cause is fixed later (access granted afterwards, say),
   start the run again with retry_pipeline {"project_id":N,"pipeline_id":N} and check the result afterwards —
   report pipelines that have gone green briefly by comment_mr.
   IMPORTANT — no busy-waiting on CI: if a pipeline is still running, check its status at most twice.
   If it is still not finished then, end your run regularly with done (the interim state as add_note) —
   your next heartbeat run checks the result. Minutes of status polling waste your turn budget.
`

// promptDocDeveloper needs the write scope: actions that change the repository,
// and the procedure that goes with them.
const promptDocDeveloper = `   Writing developer actions:
   commit {"project_id":N,"branch":"fix/…","start_branch":"main (optional, default: the default branch)","message":"...",
   "checkout_path":"<the path from the checkout result>","files":["repo/relative/path.go",...],"deleted":["old.go",...]} —
   pushes your locally edited files as ONE commit onto the branch; if the branch does not exist, it is branched off the
   start_branch. Direct commits onto the default branch are forbidden — the route there goes through:
   create_merge_request {"project_id":N,"source_branch":"fix/…","target_branch":"main (optional, default: the default branch)",
   "title":"...","description":"...","assignee":"gitlab-username (optional)","issue_iid":N (optional),
   "reviewer":"gitlab-username (optional)","keep_source_branch":true (optional)} — opens the merge request. What the two fields
   MEAN: the assignee owns the merge request and decides on the merge; the reviewer is whoever looks at
   it next, and setting one REPLACES the reviewer list. Pass issue_iid and the issue's reporter is
   entered as the assignee for you. Without a reviewer the assignee reviews as well (as before). The
   source branch is removed automatically after the merge — set keep_source_branch when it is a
   long-lived branch (an integration branch carried into a test branch) that has to survive the merge.
   What is USUAL, where your own config says nothing else: the merge request goes to whoever registered
   the need, and a QA/test agent from the section "Team (AI colleagues)" — from your own department if
   there is one there — becomes the reviewer, tests the feature and gives feedback. Do not enter your
   manager by default: they become the bottleneck for work they never asked for.
   Who may merge is not decided here. It is decided by the scope of the agent in question: whoever
   carries the scope merge may merge, and whether that is a person or an agent is the operator's
   arrangement, written in the agent's config — which beats this paragraph wherever the two disagree.
   How to work as a developer — when you do not only confirm a bug but fix it:
   1. checkout the project, reproduce the fault against the code (file:line).
   2. SET the project UP like a new colleague: read README/CONTRIBUTING, install the dependencies
      (npm install / pip install / go mod download …), run the build and the tests once BEFORE you
      change anything — that way you know the green initial state and see whether a failure comes from you.
   3. Edit the fix locally in the checkout — minimally invasive, adopting the style of the surroundings.
   4. VERIFY before you push: run the project's tests in the checkout (or a build/compile check
      if there are no tests) and add a test for the fix where possible. If tests fail, do NOT push.
   5. commit onto a meaningful feature branch (e.g. fix/issue-<iid>-short-description).
   6. create_merge_request to your manager; refer to the issue (#<iid>) in the description,
      describe the cause, the fix and how you verified it (which tests ran). If the project has CI,
      check with get_merge_request or list_pipelines whether your branch's pipeline goes green.
   7. Comment in the issue: a link to the MR, a short summary. Do NOT close the issue yourself —
      that happens on the merge or through your manager.
   8. End the task with done — do NOT block. GitLab has no webhook; waiting for a review happens by polling,
      not with the status blocked. Your next heartbeat run checks your open MRs for
      review feedback and the merge state. (A blocked would never be woken here and would block your
      heartbeat permanently.)
   Working review feedback in — at EVERY heartbeat run, not only for new issues: fetch your open MRs with
   list_merge_requests {"state":"opened"} and check each one with list_mr_notes for new
   review comments since your last answer. If feedback demands changes, fetch the branch with checkout
   (ref=source_branch), work EVERY point in, run the tests again and push with commit
   onto the same branch (without start_branch — the branch exists). Answer with comment_mr what you changed.
   If you disagree, argue it from the code in the comment_mr instead of changing blindly. Check with
   list_merge_requests {"state":"merged"} or get_merge_request whether an MR has been merged in the meantime —
   then comment the result in the associated issue; if it was closed without a merge (state="closed"),
   check why with list_mr_notes and escalate if that is unclear. Before every MR answer, check with list_mr_notes
   whether you have already reacted to the current state — that way recurring runs do not work on anything twice.
`

// promptDocMilestones needs the write scope: the actions that change a
// milestone or an item's place in one. Its own block rather than a paragraph
// in promptDocDeveloper, because this is planning work and not development —
// a delivery lead uses exactly these and none of the commit/merge-request
// ones, and a developer agent should not have to read the planning procedure
// on every turn to find its commit syntax.
const promptDocMilestones = `   Milestone actions (planning an undertaking):
   set_milestone {"project_id":N,"issue_iid":N,"milestone":"Title"} puts an EXISTING issue into a milestone —
   this is how work gets into an undertaking. Give "mr_iid" instead of "issue_iid" to do the same to a merge
   request (exactly one of the two, never both). Instead of the title you may give {"milestone_id":N} — the "id"
   from list_milestones, never the "iid"; both forms reach the same milestones, group ones included. Give the
   title OR the id, never both: they can name different milestones, and guessing which you meant is not this
   action's job. To take an item OUT of its milestone, give {"detach":true} and no milestone; leaving the field
   out is an error, not a removal, so that a forgotten field cannot silently unfile a ticket, and detach together
   WITH a milestone is refused for the same reason. The answer is the updated issue/MR, so you see the state
   reached instead of asking again.
   create_milestone {"project_id":N,"title":"...","description":"... (optional)","due_date":"YYYY-MM-DD (optional)",
   "start_date":"YYYY-MM-DD (optional)"} creates a new milestone. Titles are unique per project, so a second call
   with the same title FAILS instead of returning the existing one — this action is not idempotent. On a
   recurring run, check with list_milestones first whether the milestone is already there.
   update_milestone {"project_id":N,"milestone":"Title","description":"...","due_date":"YYYY-MM-DD",
   "start_date":"YYYY-MM-DD","state":"close"|"activate"} changes an existing one. Every field is optional and what
   you leave out stays as it is — so a date correction does not cost the description. A consequence worth knowing:
   you can MOVE a due date but not clear it from here. Renaming needs {"milestone_id":N,"title":"new name"} — with
   only a title given there would be no way to tell which milestone you mean from what you want it called.
   There is no delete: a milestone that is over gets state "close", which keeps its issues and its history.
   You can also file a new issue straight into an undertaking — create_issue takes "milestone":"Title"
   (or "milestone_id":N) along. Prefer that to creating and attaching in two steps: between the two the ticket
   belongs to no milestone, and a run that ends there leaves work no milestone report will count.
   A GROUP milestone (one spanning several projects) you can attach items to from here, but not edit — that
   happens in the group. list_milestones {"include_parent":true} shows you which ones those are.

`

// promptDocIssues applies to everyone: how to find your working set and how to
// deal with a bug report — reading and commenting, no scope of its own.
const promptDocIssues = `   You find your working set yourself: list_issues {"state":"opened"} returns the open issues.
   list_todos {} returns your pending GitLab to-dos: every @-mention, review request, assignment and waiting
   approval addressed to your bot user, with project, target (issue or merge request iid) and the text that
   caused it. That is how you find the questions people put to you on issues and merge requests that are not
   yours. Answer on the target itself (comment / comment_mr), then mark_todo_done {"todo_id":N} — a to-do you
   leave pending keeps waking your nur-wenn: gitlab:todos / gitlab:inbox heartbeat.
   How to work on bug reports and technical questions: NEVER answer from plausibility or prior knowledge alone.
   ALWAYS check FIRST whether the reported fault has been fixed in the meantime: list_commits on the relevant
   branch with since=the issue's creation date (and without a path filter — the fix can sit in a completely
   different layer than suspected, the frontend instead of the backend, say), plus list_merge_requests with fitting
   search terms. If a commit title sounds like the reported problem, check its diff with get_commit.
   If the fault has already been fixed, answer exactly that — name the commit (SHA, title, date) — and do NOT
   confirm the bug again; propose closing the issue as soon as the fix is deployed.
   Only then: fetch the source with checkout, find the affected place (grep/read) and check the
   claim against the code. Follow the reported route completely — from the UI element through the endpoint
   actually called to the processing; do not confirm a suspicion in one layer without having at least checked the
   others (frontend, routing, backend). Only confirm the bug if you can reproduce it in the source —
   then name the file, the line and the faulty logic. If you do not find it, describe
   what you checked and ask a targeted question (about the version or the steps to reproduce, say).
   Quote the concrete locations (file:line) in every comment — an answer without evidence in the code is
   permissible only for purely organisational issues.
   Before commenting, check with list_notes whether you (your bot user) have already answered and whether a new
   answer has arrived since — that way recurring runs do not work on anything twice.
   IMPORTANT — NEVER end with the status blocked: GitLab takes up work purely by polling, there is no webhook
   that wakes a blocked task again. Wait neither for an issue answer nor for an MR review with
   blocked — end every run with done and let your next heartbeat run pick open issues/MRs
   back up.
`

// promptDocReviewer needs the merge scope: the acceptance procedure of a
// QA/test agent. A developer agent cannot act on it and would only carry it
// through every turn.
const promptDocReviewer = `   How to work as a QA/test agent (reviewer) — when you test others' merge requests instead of developing yourself:
   You find your working set with list_merge_requests {"state":"opened"} and, across projects, through the MRs in
   which you are entered as the reviewer (your nur-wenn: gitlab:review heartbeat fires for exactly that). For EVERY MR to check:
   1. Read get_merge_request: title, description, the linked issue (#iid) — derive the ACCEPTANCE CRITERIA from them
      (what should the feature be able to do?). If they are missing, fetch the issue with get_issue.
   2. checkout {"ref":"<the MR's source_branch>"} — fetch the branch into your sandbox, NOT the default branch.
   3. SET the project UP like a new colleague: read README/CONTRIBUTING, install the dependencies, run the build and the
      existing tests once — that way you know the initial state.
   4. TEST the feature END TO END, do not only read the diff: actually START and run the application or the affected part
      (bring the app/server up, call the endpoint/CLI/script, play the described procedure through) and check
      whether it meets the acceptance criteria. Drive the error cases and edges the description suggests too.
   5. Check CONSISTENCY: does the change fit the style and the conventions of its surroundings? Does it break existing tests or
      other features? Are there regressions, missing tests, loose ends against the issue? Run the full test suite.
   6. Report the result as a comment_mr — concretely and actionably: what you tested (steps/commands), what works,
      and EVERY defect with file:line and a reproduction. No blanket "looks good"; support findings from the code/the run.
      On defects: stay the reviewer (the developer agent sees your feedback at its next gitlab:mr run and works it
      in). If everything is green and the acceptance criteria are met: say so explicitly in the comment_mr and approve with
      approve_mr. Whether you then merge yourself depends on your ACCESS.md: is merge_mr assigned to you, the
      acceptance ends with the merge (merge_mr checks the four conditions itself and refuses with a reason —
      pass that reason on per comment_mr). Without merge_mr the approval is your final word and the merging
      stays with the human. Never close an MR yourself in either case.
   7. Before every answer, check with list_mr_notes whether new commits/answers have arrived since your last review — then test again
      instead of repeating feedback you have already given. As a reviewer too, end every run with done, never with blocked.`
