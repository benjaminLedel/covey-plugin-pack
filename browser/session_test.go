package browser

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

func TestSiteOf(t *testing.T) {
	for host, want := range map[string]string{
		"shop.example.org": "example.org", ".Example.org": "example.org", "a.b.example.co.uk:8443": "example.co.uk",
		"ada.github.io": "ada.github.io", "127.0.0.1:4711": "127.0.0.1", "[::1]:443": "::1", "localhost": "localhost",
	} {
		if got := siteOf(host); got != want {
			t.Errorf("%s: %s, want %s", host, got, want)
		}
	}
}

func TestKeptCookie(t *testing.T) {
	one := keptCookie(&network.Cookie{Name: "__Host-s", Domain: "shop.example.org", Path: "/", Secure: true, Session: true, Expires: -1,
		SourceScheme: network.CookieSourceSchemeSecure, SourcePort: 443})
	if one.Domain != "" || one.URL != "https://shop.example.org:443/" || one.Expires != 0 {
		t.Errorf("for one host: %+v", one)
	}
	all := keptCookie(&network.Cookie{Name: "s", Domain: ".example.org", Path: "/", Expires: 2e9})
	if all.Domain != ".example.org" || all.URL != "" || all.Expires != cdp.TimeSinceEpoch(2e9) {
		t.Errorf("for a domain: %+v", all)
	}
}

// TestSessions: signed in stays signed in from one browser to the next, only
// where the host keeps it, and nothing of it is written to disk.
func TestSessions(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChromium(t))
	const token = "Regenpfeifer-0815"
	mux := http.NewServeMux()
	mux.HandleFunc("/in", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "__Host-sid", Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.SetCookie(w, &http.Cookie{Name: "long", Value: token, Path: "/", Secure: true, MaxAge: 86400})
		_, _ = fmt.Fprint(w, "in")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n := 0
		for _, c := range r.Cookies() {
			if c.Value == token {
				n++
			}
		}
		_, _ = fmt.Fprintf(w, "cookies: %d", n)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	profile := t.TempDir()
	extraOptions = []chromedp.ExecAllocatorOption{chromedp.IgnoreCertErrors, chromedp.UserDataDir(profile)}
	super.shutdown()
	t.Cleanup(func() {
		super.shutdown()
		extraOptions, super.sessions = nil, nil
	})
	ctx, sys := context.Background(), System{}
	see := func() string {
		t.Helper()
		if err := super.do(chromedp.Navigate(srv.URL)); err != nil {
			t.Fatal(err)
		}
		text, err := run(super, chromedp.Evaluate[string]("document.body.innerText"))
		if err != nil {
			t.Fatal(err)
		}
		return text
	}

	// Asking starts no browser and has nothing to say.
	if got, err := sys.Sessions(ctx, []string{"127.0.0.1"}); got != nil || err != nil || super.browserCtx != nil {
		t.Fatalf("without a browser: %v, %v", got, err)
	}
	var kept map[string][]byte
	asked := 0
	sys.SessionsFrom(func(context.Context) (map[string][]byte, error) { asked++; return kept, nil })
	if got := see(); got != "cookies: 0" || asked != 1 {
		t.Fatalf("at first: %q, asked %d times", got, asked)
	}
	if err := super.do(chromedp.Navigate(srv.URL + "/in")); err != nil {
		t.Fatal(err)
	}
	if site, err := sys.SessionSite(ctx); site != "127.0.0.1" || err != nil {
		t.Fatalf("the open site: %q, %v", site, err)
	}
	if got := see(); got != "cookies: 2" {
		t.Fatalf("signed in: %q", got)
	}
	got, err := sys.Sessions(ctx, []string{"127.0.0.1", "example.org"})
	if err != nil || len(got) != 1 || !bytes.Contains(got["127.0.0.1"], []byte(token)) {
		t.Fatalf("kept: %d sites, %v", len(got), err)
	}
	super.shutdown()

	// Nothing of it on disk, in whatever file.
	_ = filepath.WalkDir(profile, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if raw, _ := os.ReadFile(path); bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte("__Host-sid")) {
				t.Errorf("%s holds the cookie", path)
			}
		}
		return nil
	})

	if got := see(); got != "cookies: 0" {
		t.Fatalf("nothing given back: %q", got)
	}
	super.shutdown()

	// Beside one that no browser takes, and one of another site under this name.
	var s sessionState
	if err := json.Unmarshal(got["127.0.0.1"], &s); err != nil {
		t.Fatal(err)
	}
	s.Cookies = append(s.Cookies, network.CookieParam{Name: "__Host-bad", Value: "x", URL: "http://127.0.0.1/"},
		network.CookieParam{Name: "foreign", Value: "x", Domain: ".example.org", Path: "/"})
	raw, _ := json.Marshal(s)
	kept = map[string][]byte{"127.0.0.1": raw, "example.com": []byte("no JSON")}
	if got := see(); got != "cookies: 2" {
		t.Fatalf("given back: %q", got)
	}
	if other, err := sys.Sessions(ctx, []string{"example.org"}); err != nil || len(other) != 0 {
		t.Errorf("a cookie of another site came along: %v, %v", other, err)
	}

	if err := sys.DropSession(ctx, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if got := see(); got != "cookies: 0" {
		t.Errorf("signed out: %q", got)
	}
}
