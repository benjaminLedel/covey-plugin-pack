package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
	"golang.org/x/net/publicsuffix"
)

// What keeps an agent signed in from one browser to the next: the cookies of
// the sites the host names. Like the sign-in these are no actions of this
// plugin. The host stores what it gets here and gives it back when a browser
// starts; the agent has no way to either.
//
// A site is the registrable domain (example.org for shop.example.org), because
// that is as far as a cookie reaches: a sign-in at accounts.example.org is
// worth nothing at shop.example.org without the cookies of both.

const (
	sessionTimeout = 10 * time.Second
	// sessionLoad bounds how long a starting browser waits for the host.
	sessionLoad = 15 * time.Second
	// maxSession bounds what is kept of one site. A site with more than that
	// is not kept at all: half a session is none.
	maxSession = 128 << 10
)

// sessionState is what is kept of one site. The host passes it on as it is.
type sessionState struct {
	Cookies []network.CookieParam `json:"cookies"`
}

// SessionsFrom names the source a browser asks when it starts. Without one it
// starts empty, as it does when the source fails: the agent then signs in
// again.
func (System) SessionsFrom(load func(ctx context.Context) (map[string][]byte, error)) {
	super.mu.Lock()
	defer super.mu.Unlock()
	super.sessions = load
}

// siteOf is the registrable domain of a host, or the host where it has none
// (an address, a name without a dot).
func siteOf(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), ".[]")
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	if s, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return s
	}
	return host
}

// SessionSite is the site of the page that is open, empty where none is, or
// one that is not https. It starts no browser.
func (System) SessionSite(ctx context.Context) (string, error) {
	super.mu.Lock()
	defer super.mu.Unlock()
	if super.browserCtx == nil || super.browserCtx.Err() != nil {
		return "", nil
	}
	run, cancel := context.WithTimeout(super.browserCtx, sessionTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	at, err := chromedp.Run(run, chromedp.Action[string](openPage))
	if err != nil {
		return "", fmt.Errorf("session: %w", err)
	}
	u, err := url.Parse(at)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", nil
	}
	return siteOf(u.Host), nil
}

// Sessions returns what the browser holds of these sites. nil: no browser is
// open, so there is nothing to say about any of them. A site without a cookie
// is left out, and so is one with too much.
func (System) Sessions(ctx context.Context, sites []string) (map[string][]byte, error) {
	super.mu.Lock()
	defer super.mu.Unlock()
	if super.browserCtx == nil || super.browserCtx.Err() != nil {
		return nil, nil
	}
	run, cancel := context.WithTimeout(super.browserCtx, sessionTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	all, err := allCookies(run)
	if err != nil {
		return nil, fmt.Errorf("session: %w", err)
	}
	of := map[string]*sessionState{}
	for _, s := range sites {
		of[s] = &sessionState{}
	}
	for _, c := range all {
		if s := of[siteOf(c.Domain)]; s != nil && !c.PartitionKeyOpaque { // an opaque one cannot be set again
			s.Cookies = append(s.Cookies, keptCookie(c))
		}
	}
	out := map[string][]byte{}
	for site, s := range of {
		if len(s.Cookies) == 0 {
			continue
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return nil, errors.New("session: a cookie cannot be kept")
		}
		if len(raw) <= maxSession {
			out[site] = raw
		}
	}
	return out, nil
}

// DropSession signs the open browser out of a site.
func (System) DropSession(ctx context.Context, site string) error {
	super.mu.Lock()
	defer super.mu.Unlock()
	if super.browserCtx == nil || super.browserCtx.Err() != nil {
		return nil
	}
	run, cancel := context.WithTimeout(super.browserCtx, sessionTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()
	all, err := allCookies(run)
	if err != nil {
		return fmt.Errorf("session: %w", err)
	}
	// There is no call that removes one cookie of a browser context, so each is
	// set again with an end that has passed.
	var gone []*network.CookieParam
	for _, c := range all {
		if siteOf(c.Domain) == site && !c.PartitionKeyOpaque {
			p := keptCookie(c)
			p.Value, p.Expires = "", 1
			gone = append(gone, &p)
		}
	}
	if err := setCookies(run, gone); err != nil {
		return errors.New("session: the cookies could not be removed")
	}
	return nil
}

// The cookies belong to the browser context of the tab, and only the browser
// itself answers for that one: asked on the page, the calls mean the profile.
func allCookies(ctx context.Context) ([]*network.Cookie, error) {
	c := chromedp.FromContext(ctx)
	r, err := cdp.Call(ctx, c.Browser, storage.GetCookies, storage.GetCookiesParams{BrowserContextID: c.BrowserContextID})
	if err != nil {
		return nil, err
	}
	return r.Cookies, nil
}

func setCookies(ctx context.Context, list []*network.CookieParam) error {
	if len(list) == 0 {
		return nil
	}
	c := chromedp.FromContext(ctx)
	_, err := cdp.Call(ctx, c.Browser, storage.SetCookies, storage.SetCookiesParams{Cookies: list, BrowserContextID: c.BrowserContextID})
	return err
}

// keptCookie is a cookie in the form in which it can be set again. One for a
// single host is named by its address: with a domain it would become one for
// all hosts below it, and the browser refuses that for a __Host- cookie.
func keptCookie(c *network.Cookie) network.CookieParam {
	p := network.CookieParam{Name: c.Name, Value: c.Value, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly,
		SameSite: c.SameSite, Priority: c.Priority, SourceScheme: c.SourceScheme, SourcePort: c.SourcePort, PartitionKey: c.PartitionKey}
	if strings.HasPrefix(c.Domain, ".") {
		p.Domain = c.Domain
	} else {
		u := url.URL{Scheme: "https", Host: c.Domain, Path: c.Path}
		if c.SourceScheme == network.CookieSourceSchemeNonSecure {
			u.Scheme = "http"
		}
		if c.SourcePort > 0 {
			u.Host = net.JoinHostPort(c.Domain, strconv.FormatInt(c.SourcePort, 10))
		}
		p.URL = u.String()
	}
	if !c.Session {
		p.Expires = cdp.TimeSinceEpoch(c.Expires)
	}
	return p
}

// restoreLocked puts the kept sessions into a browser that has just started
// (mu is held), before any page is opened. What cannot be put back is left
// out: the agent finds itself signed out there and signs in.
func (m *manager) restoreLocked() {
	if m.sessions == nil {
		return
	}
	ask, cancel := context.WithTimeout(m.browserCtx, sessionLoad)
	defer cancel()
	kept, err := m.sessions(ask)
	if err != nil {
		return
	}
	run, stop := context.WithTimeout(m.browserCtx, sessionTimeout)
	defer stop()
	for site, raw := range kept {
		var s sessionState
		if json.Unmarshal(raw, &s) != nil {
			continue
		}
		var list []*network.CookieParam
		for i := range s.Cookies {
			host := s.Cookies[i].Domain
			if u, err := url.Parse(s.Cookies[i].URL); host == "" && err == nil {
				host = u.Host
			}
			if siteOf(host) == site {
				list = append(list, &s.Cookies[i])
			}
		}
		if setCookies(run, list) == nil {
			continue
		}
		// One the browser does not take fails them all.
		for i := range list {
			_ = setCookies(run, list[i:i+1])
		}
	}
}
