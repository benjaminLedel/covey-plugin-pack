package email

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// Mailboxes on a mailcow server (target.Provisioner): with the server's API key
// the host gives an agent an address of its own, without anybody creating the
// account by hand.
//
// Taking it back switches the mailbox off and keeps it: its mail is not ours
// to delete, and as long as it exists the address goes to nobody else.
//
// Parameters: domain (required), api (the mailcow web address, by default https
// on the host of email_url) and local (the part before the @, by default the
// agent's slug).

type mailcow struct {
	base string
	key  string
	http *http.Client
}

func newMailcow(admin target.Credential, params map[string]string) (*mailcow, string, error) {
	domain := strings.ToLower(strings.TrimSpace(params["domain"]))
	if domain == "" {
		return nil, "", errors.New("no domain for the addresses — store the secret email_provisioner_domain")
	}
	if admin.Token == "" {
		return nil, "", errors.New("the API key is missing (email_provisioner_token)")
	}
	base := strings.TrimRight(strings.TrimSpace(params["api"]), "/")
	if base == "" {
		ep, err := parseEndpoints(admin.BaseURL)
		if err != nil {
			return nil, "", err
		}
		base = "https://" + ep.IMAPHost
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !loopback(u.Hostname())) {
		return nil, "", fmt.Errorf("the mailcow address %q must be an https URL", base)
	}
	return &mailcow{base: base, key: admin.Token, http: target.Client("email", 25*time.Second)}, domain, nil
}

func loopback(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func (m *mailcow) call(ctx context.Context, method, path string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, m.base+"/api/v1/"+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-Key", m.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mailcow: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("mailcow refused the API key (HTTP %d) — it needs read and write access, and the address covey calls from has to be on its allow list", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("mailcow: HTTP %d", resp.StatusCode)
	}
	return data, nil
}

// write sends a change. mailcow answers 200 to a refusal too; the word is in
// the body, as one message or a list of them.
func (m *mailcow) write(ctx context.Context, path string, body any) error {
	data, err := m.call(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	type message struct {
		Type string `json:"type"`
		Msg  any    `json:"msg"`
	}
	var list []message
	if json.Unmarshal(data, &list) != nil {
		var one message
		if json.Unmarshal(data, &one) != nil {
			return errors.New("mailcow gave an answer that is not JSON — is this the address of its web interface?")
		}
		list = []message{one}
	}
	done := false
	for _, a := range list {
		switch a.Type {
		case "success":
			done = true
		case "error", "danger":
			return mailcowError(a.Msg)
		}
	}
	if !done {
		return errors.New("mailcow did not confirm the change")
	}
	return nil
}

// errTaken: the address exists on the server already.
var errTaken = errors.New("this address exists on the mail server already")

func mailcowError(msg any) error {
	word := ""
	switch v := msg.(type) {
	case string:
		word = v
	case []any:
		if len(v) > 0 {
			word, _ = v[0].(string)
		}
	}
	switch word {
	case "object_exists", "is_alias", "is_alias_or_mailbox":
		return errTaken
	case "domain_not_found", "access_denied":
		return errors.New("mailcow does not know the domain, or the API key may not use it")
	case "max_mailbox_exceeded":
		return errors.New("the domain has no mailbox left in mailcow")
	case "mailbox_quota_exceeded", "mailbox_quota_left_exceeded", "domain_quota_exceeded":
		return errors.New("the domain has no storage left for another mailbox in mailcow")
	}
	return fmt.Errorf("mailcow refused the change (%.80s)", word)
}

// newPassword satisfies the usual password policies: 32 random characters with
// a lower and an upper case letter, a digit and a sign.
func newPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b)[:28] + "aZ7-", nil
}

// Provision creates the agent's mailbox.
func (System) Provision(ctx context.Context, admin target.Credential, spec target.ProvisionSpec) (target.Credential, target.CredentialInfo, error) {
	fail := func(err error) (target.Credential, target.CredentialInfo, error) {
		return target.Credential{}, target.CredentialInfo{}, err
	}
	m, domain, err := newMailcow(admin, spec.Params)
	if err != nil {
		return fail(err)
	}
	ep, err := parseEndpoints(admin.BaseURL)
	if err != nil {
		return fail(err)
	}
	local := strings.ToLower(strings.TrimSpace(spec.Params["local"]))
	if local == "" {
		local = strings.ToLower(spec.AgentSlug)
	}
	addr := local + "@" + domain
	if a, err := mail.ParseAddress(addr); err != nil || a.Address != addr {
		return fail(fmt.Errorf("%q is not a mail address", addr))
	}
	pass, err := newPassword()
	if err != nil {
		return fail(err)
	}
	err = m.write(ctx, "add/mailbox", map[string]any{
		"local_part": local, "domain": domain, "name": spec.AgentName,
		"password": pass, "password2": pass, "authsource": "mailcow",
		"active": 1, "force_pw_update": 0, "protocol_access": []string{"imap", "smtp"},
		"tags": []string{"covey"},
	})
	if err != nil {
		return fail(err)
	}
	return target.Credential{BaseURL: ep.url(true), Token: addr + ":" + pass}, target.CredentialInfo{ID: addr}, nil
}

// Deprovision switches the mailbox off. One that is gone is no error.
func (System) Deprovision(ctx context.Context, admin target.Credential, spec target.ProvisionSpec, id string) error {
	if a, err := mail.ParseAddress(id); err != nil || a.Address != id {
		return fmt.Errorf("%q is not a mail address", id)
	}
	m, _, err := newMailcow(admin, spec.Params)
	if err != nil {
		return err
	}
	raw, err := m.call(ctx, http.MethodGet, "get/mailbox/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	if s := strings.TrimSpace(string(raw)); s == "{}" || s == "[]" || s == "" {
		return nil
	}
	return m.write(ctx, "edit/mailbox", map[string]any{"items": []string{id}, "attr": map[string]any{"active": 0}})
}

var _ target.Provisioner = System{}
