package github

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// WritesWorkSignature implements target.SignatureWriter. A read-only run
// already saw the firing version. Recomputing its per-item watermark as
// though it had written would put the same review back in the queue.
func (System) WritesWorkSignature(subject string) bool {
	switch subject {
	case "github:comment", "github:comment_pr", "github:escalate",
		"github:approve_pr", "github:request_changes", "github:commit",
		"github:create_issue", "github:create_pull_request", "github:set_state",
		"github:assign", "github:request_review":
		return true
	}
	return false
}

// HasWorkSignedSince is the post-run check. Leave a thread at its firing
// version if another author contributed while the agent was working. This
// stops the agent's own reply from acknowledging the other contribution.
func (System) HasWorkSignedSince(ctx context.Context, cred target.Credential, kind, fired string) (bool, string, error) {
	return workCheck{fired: firedVersions(fired), afterRun: true}.check(ctx, cred, kind)
}

// HasWorkSignedForPoll also sees the last firing, but returns current versions.
// A review may have landed just BEFORE the bot's reply. In that case the
// usual last-author check alone would hide the thread on the next poll.
func (System) HasWorkSignedForPoll(ctx context.Context, cred target.Credential, kind, fired string) (bool, string, error) {
	return workCheck{fired: firedVersions(fired)}.check(ctx, cred, kind)
}

type workCheck struct {
	fired    map[string]string
	afterRun bool
}

func firedVersions(sig string) map[string]string {
	entries, ok := target.WorkEntries(sig)
	if !ok {
		return nil
	}
	versions := make(map[string]string, len(entries))
	for _, e := range entries {
		versions[e.Key] = e.Version
	}
	return versions
}

// GitHub assigns IDs separately for conversation comments, submitted reviews
// and diff comments. A single maximum can hide a new review behind a much
// larger (but older) conversation comment ID.
type threadIDs [3]int64

func commentStream(kind string) int {
	switch kind {
	case "review":
		return 1
	case "review_comment":
		return 2
	default:
		return 0
	}
}

func parseThreadIDs(version string) (threadIDs, bool) {
	if version == "" {
		return threadIDs{}, false
	}
	ids, _, _ := strings.Cut(version, "+")
	parts := strings.Split(ids, ":")
	var result threadIDs
	if len(parts) != 1 && len(parts) != len(result) {
		return result, false
	}
	for i, part := range parts {
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id < 0 {
			return threadIDs{}, false
		}
		result[i] = id
	}
	return result, true
}

func (ids threadIDs) version(head string) string {
	// Keep the existing format for issues and PRs without review activity.
	v := strconv.FormatInt(ids[0], 10)
	if ids[1] != 0 || ids[2] != 0 {
		v += fmt.Sprintf(":%d:%d", ids[1], ids[2])
	}
	if head != "" {
		v += "+" + head[:min(len(head), 12)]
	}
	return v
}

// Use the very same comments for author attribution and for signing. A
// second read could observe a different thread and costs another API call.
func (check workCheck) addThread(waiting []string, key string, comments []Comment, head, me string, requested bool) []string {
	was := check.fired[key]
	before, seen := parseThreadIDs(was)
	var now threadIDs
	var foreign bool
	for _, c := range comments {
		stream := commentStream(c.Kind)
		now[stream] = max(now[stream], c.ID)
		if seen && c.ID > before[stream] && (me == "" || !strings.EqualFold(c.User.Login, me)) {
			foreign = true
		}
	}
	if foreign && check.afterRun {
		return append(waiting, key+"@"+was)
	}
	if !foreign && !requested && lastCommentIsMine(comments, me) {
		return waiting
	}
	return append(waiting, key+"@"+now.version(head))
}
