package gitlab

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// A GitLab token's lifetime, its successor and — for covey's automatic access
// provisioning — its creation and revocation:
//
//   - Inspect reads GET /personal_access_tokens/self. That endpoint answers for
//     a personal access token and equally for a group or project access token
//     (those are the personal tokens of a bot user), with the token's id and
//     expiry date. An OAuth or job token is refused there; Inspect then says
//     what Probe said and nothing more.
//   - Rotate uses POST /personal_access_tokens/self/rotate. GitLab revokes the
//     old token in the same step — there is no window in which both work — so
//     Revoke afterwards usually finds nothing left to do. The host stores the
//     successor right after Rotate returns; using the old one after that would
//     make GitLab revoke the whole token family, which is why the successor is
//     returned unconditionally.
//   - Provision creates a group access token for one agent from the
//     organization's provisioner token (POST /groups/:id/access_tokens), and
//     Deprovision deletes it again. The group is the parameter "group"
//     (secret gitlab_provisioner_group: a full path or a numeric id).

// provisionedPrefix names the group access tokens covey creates, so that a
// look at the group's token list says whose a token is.
const provisionedPrefix = "covey-"

// maxLifetime is the longest lifetime asked for. GitLab's default maximum for
// an access token is 365 days; an instance may allow more or less, and the
// date it grants is the one reported back.
const maxLifetime = 365 * 24 * time.Hour

// GitLab access levels. Maintainer (40) and Owner (50) are never granted
// automatically — merging into protected branches, changing settings or
// members stays a decision a person makes by hand.
const (
	accessReporter  = 20
	accessDeveloper = 30
)

type accessToken struct {
	ID        int      `json:"id"`
	Name      string   `json:"name"`
	Token     string   `json:"token,omitempty"`
	Scopes    []string `json:"scopes"`
	ExpiresAt string   `json:"expires_at"`
	Active    bool     `json:"active"`
	Revoked   bool     `json:"revoked"`
}

// Inspect is Probe plus what GitLab says about the token itself.
func (s System) Inspect(ctx context.Context, cred target.Credential) (target.CredentialInfo, error) {
	identity, err := s.Probe(ctx, cred)
	if err != nil {
		return target.CredentialInfo{}, err
	}
	info := target.CredentialInfo{Identity: identity}
	var self accessToken
	if err := NewClient(cred.BaseURL, cred.Token).do(ctx, http.MethodGet, "/personal_access_tokens/self", nil, &self); err != nil {
		// Not a personal/group/project access token, or an instance that
		// predates the endpoint: the credential still works.
		return info, nil
	}
	if self.ID > 0 {
		info.ID = strconv.Itoa(self.ID)
	}
	info.ExpiresAt = parseDate(self.ExpiresAt)
	info.Rotatable = self.ID > 0 && canSelfRotate(self.Scopes)
	return info, nil
}

// canSelfRotate: the rotate endpoint needs the api or the self_rotate scope.
func canSelfRotate(scopes []string) bool {
	return slices.Contains(scopes, "api") || slices.Contains(scopes, "self_rotate")
}

// Rotate mints the successor through the token itself; GitLab revokes the old
// one in the same step (see the note at the top of the file).
func (s System) Rotate(ctx context.Context, cred target.Credential) (target.Credential, target.CredentialInfo, error) {
	body := map[string]any{"expires_at": expiryDate(time.Time{})}
	var next accessToken
	if err := NewClient(cred.BaseURL, cred.Token).do(ctx, http.MethodPost, "/personal_access_tokens/self/rotate", body, &next); err != nil {
		return target.Credential{}, target.CredentialInfo{}, err
	}
	if next.Token == "" {
		return target.Credential{}, target.CredentialInfo{}, errors.New("gitlab rotated the token but did not return the new value")
	}
	return target.Credential{BaseURL: cred.BaseURL, Token: next.Token, CA: cred.CA, Login: cred.Login},
		target.CredentialInfo{ID: idString(next.ID), ExpiresAt: parseDate(next.ExpiresAt), Rotatable: true},
		nil
}

// Revoke revokes a token by id with the (new) credential. After Rotate the old
// token is already revoked by GitLab, so a token that is gone or inactive is
// the outcome asked for, not a failure.
func (s System) Revoke(ctx context.Context, cred target.Credential, id string) error {
	if _, err := strconv.Atoi(strings.TrimSpace(id)); err != nil {
		return nil
	}
	c := NewClient(cred.BaseURL, cred.Token)
	var tok accessToken
	if err := c.do(ctx, http.MethodGet, "/personal_access_tokens/"+id, nil, &tok); err != nil {
		if notFound(err) {
			return nil
		}
		return err
	}
	if tok.Revoked || !tok.Active {
		return nil
	}
	err := c.do(ctx, http.MethodDelete, "/personal_access_tokens/"+id, nil, nil)
	if notFound(err) {
		return nil
	}
	return err
}

// Provision creates the agent's own group access token.
func (s System) Provision(ctx context.Context, admin target.Credential, spec target.ProvisionSpec) (target.Credential, target.CredentialInfo, error) {
	group := strings.TrimSpace(spec.Params["group"])
	if group == "" {
		return target.Credential{}, target.CredentialInfo{}, errors.New("no group to create the token in — store the secret gitlab_provisioner_group (group path or id)")
	}
	slug := strings.TrimSpace(spec.AgentSlug)
	if slug == "" {
		return target.Credential{}, target.CredentialInfo{}, errors.New("no agent slug to name the token after")
	}
	level, scopes := grantFor(spec.Scopes)
	body := map[string]any{
		"name":         provisionedPrefix + slug,
		"scopes":       scopes,
		"access_level": level,
		"expires_at":   expiryDate(spec.ExpiresAt),
	}
	if spec.AgentName != "" {
		body["description"] = "covey agent " + spec.AgentName
	}
	c := NewClient(admin.BaseURL, admin.Token)
	path := "/groups/" + url.PathEscape(group) + "/access_tokens"
	var created accessToken
	err := c.do(ctx, http.MethodPost, path, body, &created)
	if err != nil && slices.Contains(scopes, "self_rotate") && isBadRequest(err) {
		// An instance that predates the self_rotate scope (GitLab < 17.9)
		// refuses it. The token is created without — it then cannot renew
		// itself and simply runs out at its expiry.
		body["scopes"] = slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return s == "self_rotate" })
		err = c.do(ctx, http.MethodPost, path, body, &created)
	}
	if err != nil {
		return target.Credential{}, target.CredentialInfo{}, err
	}
	if created.Token == "" || created.ID == 0 {
		return target.Credential{}, target.CredentialInfo{}, errors.New("gitlab created the group access token but did not return its value or id")
	}
	return target.Credential{BaseURL: admin.BaseURL, CA: admin.CA, Token: created.Token},
		target.CredentialInfo{
			Identity:  created.Name,
			ID:        strconv.Itoa(created.ID),
			ExpiresAt: parseDate(created.ExpiresAt),
			Rotatable: canSelfRotate(created.Scopes),
		}, nil
}

// Deprovision deletes the agent's group access token. One that is already
// gone is the outcome asked for.
func (s System) Deprovision(ctx context.Context, admin target.Credential, spec target.ProvisionSpec, id string) error {
	group := strings.TrimSpace(spec.Params["group"])
	if group == "" {
		return errors.New("no group to revoke the token in — the secret gitlab_provisioner_group is missing")
	}
	if _, err := strconv.Atoi(strings.TrimSpace(id)); err != nil {
		return fmt.Errorf("not a gitlab token id: %q", id)
	}
	err := NewClient(admin.BaseURL, admin.Token).do(ctx, http.MethodDelete,
		"/groups/"+url.PathEscape(group)+"/access_tokens/"+strings.TrimSpace(id), nil, nil)
	if notFound(err) {
		return nil
	}
	return err
}

// grantFor maps the agent's ACCESS.md scopes onto a GitLab role and token
// scopes. Only read → Reporter with read-only token scopes; write or comment
// → Developer with api. No scopes means the whole system (covey's rule), which
// is Developer too — never more. "merge" does not raise the role: merging into
// a protected branch needs Maintainer, and that is granted by hand.
func grantFor(scopes []string) (level int, tokenScopes []string) {
	if len(scopes) == 0 || slices.Contains(scopes, "write") || slices.Contains(scopes, "comment") {
		return accessDeveloper, []string{"api"}
	}
	return accessReporter, []string{"read_api", "read_repository", "self_rotate"}
}

// expiryDate is the date GitLab is asked for: the requested one, capped at
// maxLifetime from now, defaulting to it.
func expiryDate(want time.Time) string {
	limit := time.Now().UTC().Add(maxLifetime)
	if want.IsZero() || want.After(limit) {
		want = limit
	}
	return want.UTC().Format("2006-01-02")
}

// parseDate reads GitLab's expires_at, a plain date ("2027-01-31") — the token
// stops working at the start of that day, UTC. Empty: never expires.
func parseDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{"2006-01-02", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

func idString(id int) string {
	if id <= 0 {
		return ""
	}
	return strconv.Itoa(id)
}

func isBadRequest(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusBadRequest
}
