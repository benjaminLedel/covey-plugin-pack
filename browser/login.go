package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// Signing in without the agent's hand, as the autofill of a password manager
// does it. Like the live view it is no action of this plugin: the daemon calls
// it, because the login comes from the control plane and must not pass through
// anything the agent writes or reads.
//
// Everything happens under the manager's lock, from finding the form to
// emptying it: no action of the agent, and so no picture and no reading of the
// page, comes in between.

const (
	// loginTimeout bounds the whole of it.
	loginTimeout = 60 * time.Second
	// loginStep is how long the page has after a step to show the next one.
	loginStep = 10 * time.Second
	loginPoll = 250 * time.Millisecond
	// loginSteps bounds the way: name, password, code, and one to spare.
	loginSteps = 4
)

// loginJS finds the sign-in form, fills in one step of it and empties it.
//
// The value and the address it is meant for arrive in the same call, and the
// address is compared before anything is written: a page that has gone
// somewhere else in the meantime gets nothing. location cannot be redefined by
// a page.
const loginJS = `function (raw) {
  const {op, origin, value} = JSON.parse(raw);
  const all = (root, out) => {
    for (const e of root.querySelectorAll('*')) {
      if (e.tagName === 'INPUT') out.push(e);
      if (e.shadowRoot) all(e.shadowRoot, out);
    }
    return out;
  };
  const inputs = all(document, []);
  if (op === 'clear') {
    if (location.origin !== origin) return {};
    for (const e of inputs) if (e.value === value) {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, '');
      e.dispatchEvent(new Event('input', {bubbles: true}));
      e.dispatchEvent(new Event('change', {bubbles: true}));
      if (e.value === value) e.remove();
    }
    return {};
  }
  const shown = e => {
    if (e.disabled || e.readOnly) return false;
    const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 4 && r.height > 4 && s.visibility !== 'hidden' && s.display !== 'none' && Number(s.opacity) > 0.05 && !e.closest('[aria-hidden="true"]');
  };
  const hint = e => [e.name, e.id, e.placeholder, e.getAttribute('aria-label'), ...[...(e.labels || [])].map(l => l.textContent)].join(' ').toLowerCase();
  const auto = e => (e.autocomplete || '').toLowerCase();
  const text = e => ['text', 'email', 'tel', 'number', ''].includes(e.type);
  const vis = inputs.filter(shown);
  const isCode = e => auto(e).includes('one-time-code') ||
    ((text(e) || e.type === 'password') && /\botp\b|totp|\b2fa\b|\bmfa\b|two.?factor|one.?time|verification.?code|auth(entication)?.?code|security.?code|einmal|best(ä|ae)tigungscode/.test(hint(e)));
  const codes = vis.filter(isCode);
  const pws = vis.filter(e => e.type === 'password' && !isCode(e));
  let pw = pws.find(e => auto(e).includes('current-password'));
  if (!pw && pws.length === 1 && !auto(pws[0]).includes('new-password')) pw = pws[0];
  const isName = e => text(e) && !isCode(e) && (/username|email/.test(auto(e)) || e.type === 'email' ||
    /user|login|log.in|e.?mail|account|konto|benutzer|anmelde|kennung|identifier/.test(hint(e)));
  let name = null;
  if (pw) {
    const same = vis.filter(e => text(e) && !isCode(e) && e.form === pw.form && (pw.compareDocumentPosition(e) & Node.DOCUMENT_POSITION_PRECEDING));
    name = same.find(isName) || same[same.length - 1] || null;
  } else {
    const found = vis.filter(isName).filter(e => !/search|such|newsletter/.test(hint(e) + ' ' + (e.form ? (e.form.getAttribute('role') || '') + e.form.className + e.form.id : '').toLowerCase()));
    name = found.find(e => auto(e).includes('username')) || (found.length === 1 ? found[0] : null);
  }
  const has = {password: !!pw, name: !!name, code: codes.length === 1, codes: codes.length, new: pws.length > 0 && !pw, origin: location.origin,
    passwords: pws.length, current: pws.some(e => auto(e).includes('current-password'))};
  // The name of an account that is being opened: what one signs in with later.
  // It may stand in a step before the password, in no field at all.
  const before = vis.filter(e => isName(e) && (!pws[0] || e.form === pws[0].form));
  const fresh = before.find(e => auto(e).includes('username')) || before.find(e => e.type === 'email' || auto(e).includes('email')) || before[0] || null;
  has.named = !!fresh;
  has.typed = fresh ? fresh.value.trim() : '';
  has.max = Math.min(...pws.map(e => e.maxLength > 0 ? e.maxLength : 9999), 9999) % 9999;
  if (op === 'look') return has;
  if (location.origin !== origin) return {moved: true};
  const fields = {password: [pw], name: [name], code: [codes[0]], 'new name': [fresh], 'new password': pws}[op].filter(Boolean);
  if (!fields.length) return {};
  if (op === 'name' && fields[0].value === value) return fields[0].focus(), {ok: true};
  for (const field of fields) {
    field.focus();
    // The setter of the prototype: frameworks that watch a field put one of
    // their own on the element and would miss the change otherwise.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, value);
    field.dispatchEvent(new InputEvent('input', {bubbles: true, inputType: 'insertText'}));
    field.dispatchEvent(new Event('change', {bubbles: true}));
  }
  return {ok: fields.every(f => f.value === value)};
}`

// submitJS sends the form the focused field is in, by its own button. false:
// there is none that is clearly it, and Enter has to do.
const submitJS = `function () {
  let e = document.activeElement;
  while (e && e.shadowRoot && e.shadowRoot.activeElement) e = e.shadowRoot.activeElement;
  if (!e || !e.form) return false;
  const b = [...e.form.elements].find(b => b.type === 'submit' && !b.disabled && b.getBoundingClientRect().width > 0);
  if (!b) return false;
  b.click();
  return true;
}`

type loginLook struct {
	Password bool   `json:"password"`
	Name     bool   `json:"name"`
	Code     bool   `json:"code"`
	Codes    int    `json:"codes"`
	New      bool   `json:"new"`
	Origin   string `json:"origin"`
	OK       bool   `json:"ok"`
	Moved    bool   `json:"moved"`
	// Of a form that opens an account: how many fields for a password, whether
	// one asks for the one there is, the name's field and what stands in it,
	// and the most characters a password may have (0: unsaid).
	Passwords int    `json:"passwords"`
	Current   bool   `json:"current"`
	Named     bool   `json:"named"`
	Typed     string `json:"typed"`
	Max       int    `json:"max"`
}

func (l loginLook) form() bool { return l.Password || l.Name || l.Code }

func loginCall(op, origin, value string) chromedp.Action[loginLook] {
	raw, _ := json.Marshal(map[string]string{"op": op, "origin": origin, "value": value})
	return callWithArgs[loginLook](loginJS, string(raw))
}

// openPage is the address of the page as the browser states it.
func openPage(ctx context.Context, t *chromedp.Target) (string, error) {
	h, err := cdp.Call(ctx, t, page.GetNavigationHistory, cdp.Empty{})
	if err != nil {
		return "", err
	}
	if i := int(h.CurrentIndex); i >= 0 && i < len(h.Entries) {
		return h.Entries[i].URL, nil
	}
	return "", errors.New("no page is open")
}

// Login signs in on the page that is open. lookup is asked for the login of
// its site, a host with its port where that is not the usual one; code for a
// one-time code, when the page wants one. An error of lookup is returned as it
// is.
//
// It says what happened and does not judge whether the site let the person in:
// that stands on the page, which the agent reads next.
func (System) Login(ctx context.Context,
	lookup func(ctx context.Context, site string) (user, password string, err error),
	code func(ctx context.Context) (string, error),
) (map[string]any, error) {
	super.mu.Lock()
	defer super.mu.Unlock()
	if super.browserCtx == nil || super.browserCtx.Err() != nil {
		return nil, errors.New("login: open the sign-in page first")
	}
	run, cancel := context.WithTimeout(super.browserCtx, loginTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()

	at, err := chromedp.Run(run, chromedp.Action[string](openPage))
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	u, err := url.Parse(at)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("login: only on an https page")
	}
	origin := "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	look, err := waitForm(run, 3*time.Second, func(l loginLook) bool { return l.form() })
	if err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	switch {
	case look.New:
		return nil, errors.New("login: this form sets a new password; it is not a sign-in form. To open an account, call sign_up")
	case !look.form():
		return nil, errors.New("login: no sign-in form on this page. Open the sign-in page or its dialog first; " +
			"a form inside a frame of another site cannot be filled in")
	case look.Origin != origin:
		return nil, errors.New("login: the page has just moved on; look at it and try again")
	}
	user, password, err := lookup(run, u.Host)
	if err != nil {
		return nil, err
	}
	// Whatever happens from here on: no password stays on the page.
	defer func() {
		ctx, cancel := context.WithTimeout(super.browserCtx, liveTimeout)
		defer cancel()
		_, _ = chromedp.Run(ctx, loginCall("clear", origin, password))
	}()

	var filled []string
	done := map[string]bool{}
	fill := func(op, value string) error {
		r, err := chromedp.Run(run, loginCall(op, origin, value))
		switch {
		case err != nil:
			return fmt.Errorf("login: %w", err)
		case r.Moved:
			return errors.New("login: the page moved to another site; nothing more was filled in")
		case !r.OK:
			return fmt.Errorf("login: the field for the %s did not take it", op)
		}
		done[op] = true
		filled = append(filled, op)
		return nil
	}
	result := func(next string) (map[string]any, error) {
		out := map[string]any{"filled": filled, "next": next}
		if at, err := chromedp.Run(run, chromedp.Action[string](openPage)); err == nil {
			out["url"] = at
		}
		if title, err := chromedp.Run(run, chromedp.Title()); err == nil {
			out["title"] = title
		}
		return out, nil
	}
	// gone: the site took the form. The host keeps the session from here on.
	gone := func(next string) (map[string]any, error) {
		out, err := result(next)
		out["form_gone"] = true
		return out, err
	}
	for range loginSteps {
		switch {
		case look.Password && !done["password"]:
			if look.Name && !done["name"] {
				if err := fill("name", user); err != nil {
					return nil, err
				}
			}
			if err := fill("password", password); err != nil {
				return nil, err
			}
		case look.Code && !done["code"]:
			c, err := code(run)
			if err != nil {
				return result("The site asks for a one-time code and none can be made here (" + err.Error() +
					"). Ask a person to your browser for this step.")
			}
			if err := fill("code", c); err != nil {
				return nil, err
			}
		case look.Name && !look.Password && !done["name"]:
			if err := fill("name", user); err != nil {
				return nil, err
			}
		default:
			if look.Codes > 1 {
				return result("The site asks for a code in several fields. Ask a person to your browser for this step.")
			}
			return result("Look at the page: the form is still there. If the site says that the login is wrong, call browser/login {\"refused\":true}.")
		}
		if err := send(run); err != nil {
			return nil, fmt.Errorf("login: %w", err)
		}
		was := look
		// Nothing left to fill in, or the next step.
		look, err = waitForm(run, loginStep, func(l loginLook) bool {
			return !l.form() || l.Codes > 1 || l.Origin != was.Origin || l.Password && !done["password"] || l.Code && !done["code"]
		})
		if err != nil {
			return nil, fmt.Errorf("login: %w", err)
		}
		if look.Origin != origin {
			return gone("The form was sent and the site went on to another address. Look at the page.")
		}
		if !look.form() && look.Codes == 0 {
			return gone("The form was sent and is gone. Look at the page before you go on.")
		}
	}
	return result("Look at the page: the form is still there.")
}

// send lets the page take in what was filled in, then sends the form.
func send(ctx context.Context) error {
	select {
	case <-time.After(loginPoll):
	case <-ctx.Done():
		return ctx.Err()
	}
	ok, err := chromedp.Run(ctx, callWithArgs[bool](submitJS))
	if err != nil {
		return err
	}
	if !ok {
		_, err = chromedp.Run(ctx, chromedp.KeyEvent(kb.Enter))
	}
	return err
}

// waitForm looks until ok holds twice in a row or the time is up, and returns
// what it saw last. A page between two addresses answers with errors; those
// are waited out.
func waitForm(ctx context.Context, patience time.Duration, ok func(loginLook) bool) (loginLook, error) {
	var (
		last loginLook
		err  error
		seen int
	)
	for end := time.Now().Add(patience); ; {
		var l loginLook
		if l, err = chromedp.Run(ctx, loginCall("look", "", "")); err == nil {
			if last = l; !ok(l) {
				seen = 0
			} else if seen++; seen == 2 {
				return l, nil
			}
		} else {
			seen = 0
		}
		if time.Now().After(end) {
			if last.Origin != "" {
				return last, nil
			}
			return last, err
		}
		select {
		case <-time.After(loginPoll):
		case <-ctx.Done():
			return last, ctx.Err()
		}
	}
}
