package m365

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// A Microsoft 365 user for the agent (target.Provisioner). Graph cannot create
// a shared mailbox, so the agent gets a user with a licence, as a person would.
//
// Two app registrations, because Graph permissions hold for the whole tenant:
// the one that creates users (m365_provisioner_token) stays with the host; the
// one that reads and sends mail (m365_provisioner_app) is what an agent works
// with, and the Exchange scope keeps it to the users in the department below.
//
// Taking it back blocks the user and keeps the mailbox and the licence: what
// happens to them is the organization's to decide.

// department marks the users covey created, for the Exchange scope.
const department = "covey"

var (
	countryRe = regexp.MustCompile(`^[A-Z]{2}$`)
	guidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
)

func provisioner(ctx context.Context, admin target.Credential, local, domain string) (*Client, Config, error) {
	// m365_url may carry other endpoints (a national cloud); its mailbox, if
	// any, is not the one meant here.
	base := local + "@" + domain
	for _, part := range strings.Fields(admin.BaseURL) {
		if strings.HasPrefix(part, "graph=") || strings.HasPrefix(part, "login=") {
			base += " " + part
		}
	}
	cfg, err := ParseConfig(base, admin.Token)
	if err != nil {
		return nil, cfg, err
	}
	tok, err := cfg.AccessToken(ctx)
	if err != nil {
		return nil, cfg, err
	}
	return NewClient(cfg, tok), cfg, nil
}

// Provision creates the user and gives it the licence. The mailbox follows
// within a few minutes; until then the plugin answers that there is none.
func (System) Provision(ctx context.Context, admin target.Credential, spec target.ProvisionSpec) (target.Credential, target.CredentialInfo, error) {
	fail := func(err error) (target.Credential, target.CredentialInfo, error) {
		return target.Credential{}, target.CredentialInfo{}, err
	}
	p := func(name string) string { return strings.TrimSpace(spec.Params[name]) }
	domain, app, licence, country := strings.ToLower(p("domain")), p("app"), p("licence"), strings.ToUpper(p("country"))
	switch {
	case domain == "":
		return fail(errors.New("no domain for the addresses — store the secret m365_provisioner_domain"))
	case strings.Count(app, ":") < 2:
		return fail(errors.New("the app registration the agents work with is missing — store the secret m365_provisioner_app (tenant-id:client-id:client-secret)"))
	case app == strings.TrimSpace(admin.Token):
		return fail(errors.New("the agents need an app registration of their own (m365_provisioner_app): with this one they could create users"))
	case !guidRe.MatchString(licence):
		return fail(errors.New("the licence is missing — store the skuId of a licence with a mailbox as m365_provisioner_licence"))
	case !countryRe.MatchString(country):
		return fail(errors.New("the country is missing — store it as m365_provisioner_country (two letters, e.g. DE); Microsoft wants it for the licence"))
	}
	local := strings.ToLower(p("local"))
	if local == "" {
		local = strings.ToLower(spec.AgentSlug)
	}
	addr := local + "@" + domain
	if a, err := mail.ParseAddress(addr); err != nil || a.Address != addr {
		return fail(fmt.Errorf("%q is not a mail address", addr))
	}
	c, cfg, err := provisioner(ctx, admin, local, domain)
	if err != nil {
		return fail(err)
	}
	// Nobody signs in with it: the agent works through the app registration.
	secret := make([]byte, 24)
	if _, err := rand.Read(secret); err != nil {
		return fail(err)
	}
	name := spec.AgentName
	if name == "" {
		name = spec.AgentSlug
	}
	var user struct {
		ID string `json:"id"`
	}
	err = c.do(ctx, http.MethodPost, cfg.GraphBase+"/v1.0/users", map[string]any{
		"accountEnabled": true, "displayName": name, "mailNickname": local, "userPrincipalName": addr,
		"usageLocation": country, "department": department,
		"passwordProfile": map[string]any{"password": base64.RawURLEncoding.EncodeToString(secret) + "aZ7-", "forceChangePasswordNextSignIn": false},
	}, &user)
	if err != nil {
		if strings.Contains(err.Error(), "userPrincipalName already exists") || strings.Contains(err.Error(), "ObjectConflict") {
			err = errors.New("this address exists in Microsoft 365 already")
		}
		return fail(err)
	}
	if user.ID == "" {
		return fail(errors.New("graph did not name the new user"))
	}
	u := cfg.GraphBase + "/v1.0/users/" + url.PathEscape(user.ID)
	err = c.do(ctx, http.MethodPost, u+"/assignLicense", map[string]any{
		"addLicenses": []map[string]any{{"skuId": licence, "disabledPlans": []string{}}}, "removeLicenses": []string{},
	}, nil)
	if err != nil {
		// Without a licence it has no mailbox: the user made a moment ago goes.
		if derr := c.do(ctx, http.MethodDelete, u, nil, nil); derr != nil {
			return fail(fmt.Errorf("no licence for %s (%w); the user stays behind, remove it in Microsoft 365", addr, err))
		}
		return fail(fmt.Errorf("no licence for %s: %w", addr, err))
	}
	base := addr
	for _, part := range strings.Fields(admin.BaseURL) {
		if strings.HasPrefix(part, "graph=") || strings.HasPrefix(part, "login=") {
			base += " " + part
		}
	}
	return target.Credential{BaseURL: base, Token: app}, target.CredentialInfo{ID: user.ID}, nil
}

// Deprovision blocks the user. One that is gone is no error.
func (System) Deprovision(ctx context.Context, admin target.Credential, spec target.ProvisionSpec, id string) error {
	if !guidRe.MatchString(id) {
		return fmt.Errorf("%q is not the id of a user", id)
	}
	c, cfg, err := provisioner(ctx, admin, "covey", strings.TrimSpace(spec.Params["domain"]))
	if err != nil {
		return err
	}
	err = c.do(ctx, http.MethodPatch, cfg.GraphBase+"/v1.0/users/"+url.PathEscape(id), map[string]any{"accountEnabled": false}, nil)
	if err != nil && strings.Contains(err.Error(), "HTTP 404") {
		return nil
	}
	return err
}

var _ target.Provisioner = System{}
