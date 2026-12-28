package browser

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

// SignUp opens an account with the registration form that is open: the agent
// has filled in everything else. create is asked for the name and the password
// of the account, with the site and what stands in the form as the name so
// far. An error of create is returned as it is.
//
// Like Login it is called by the daemon and works under the manager's lock
// from finding the form to emptying it. sent says whether the form went out.
func (System) SignUp(ctx context.Context,
	create func(ctx context.Context, site, name string) (user, password string, err error),
) (out map[string]any, sent bool, err error) {
	super.mu.Lock()
	defer super.mu.Unlock()
	if super.browserCtx == nil || super.browserCtx.Err() != nil {
		return nil, false, errors.New("sign_up: open the registration form first")
	}
	run, cancel := context.WithTimeout(super.browserCtx, loginTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()

	at, err := chromedp.Run(run, chromedp.Action[string](openPage))
	if err != nil {
		return nil, false, fmt.Errorf("sign_up: %w", err)
	}
	u, err := url.Parse(at)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, false, errors.New("sign_up: only on an https page")
	}
	origin := "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	look, err := waitForm(run, 3*time.Second, func(l loginLook) bool { return l.Passwords > 0 })
	switch {
	case err != nil:
		return nil, false, fmt.Errorf("sign_up: %w", err)
	case look.Passwords == 0:
		return nil, false, errors.New("sign_up: no field for a password on this page. Go on to the step of the registration that asks for one; " +
			"a form inside a frame of another site cannot be filled in")
	case look.Current:
		return nil, false, errors.New("sign_up: this form asks for the password of an account there is already; to sign in, call login")
	case look.Origin != origin:
		return nil, false, errors.New("sign_up: the page has just moved on; look at it and try again")
	}
	user, password, err := create(run, u.Host, look.Typed)
	if err != nil {
		return nil, false, err
	}
	if look.Max > 0 && look.Max < len(password) {
		return nil, false, fmt.Errorf("sign_up: the site takes only %d characters for a password; ask a person to your browser for this step", look.Max)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(super.browserCtx, liveTimeout)
		defer cancel()
		_, _ = chromedp.Run(ctx, loginCall("clear", origin, password))
	}()
	var filled []string
	fill := func(op, value string) error {
		r, err := chromedp.Run(run, loginCall(op, origin, value))
		switch {
		case err != nil:
			return fmt.Errorf("sign_up: %w", err)
		case r.Moved:
			return errors.New("sign_up: the page moved to another site; nothing more was filled in")
		case !r.OK:
			return fmt.Errorf("sign_up: the field for the %s did not take it", strings.TrimPrefix(op, "new "))
		}
		filled = append(filled, strings.TrimPrefix(op, "new "))
		return nil
	}
	if look.Named && look.Typed == "" {
		if err := fill("new name", user); err != nil {
			return nil, false, err
		}
	}
	if err := fill("new password", password); err != nil {
		return nil, false, err
	}
	if err := send(run); err != nil {
		return nil, true, fmt.Errorf("sign_up: %w", err)
	}
	look, err = waitForm(run, loginStep, func(l loginLook) bool { return l.Passwords == 0 || l.Origin != origin })
	if err != nil {
		return nil, true, fmt.Errorf("sign_up: %w", err)
	}
	out = map[string]any{"filled": filled, "username": user}
	if look.Passwords == 0 || look.Origin != origin {
		out["form_gone"] = true
		out["next"] = "The form was sent and is gone. Look at the page: many sites send a code or a link to the address first."
	} else {
		out["next"] = "The form is still there. Look at the page for what the site wants, correct it and call sign_up again; the password stays the same. " +
			"If there is an account for this address already, do not try another one."
	}
	if at, err := chromedp.Run(run, chromedp.Action[string](openPage)); err == nil {
		out["url"] = at
	}
	if title, err := chromedp.Run(run, chromedp.Title()); err == nil {
		out["title"] = title
	}
	return out, true, nil
}
