package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/chromedp/chromedp"
)

const secretWord = "Kiebitz-4711"

// signInSite is a site with the ways of signing in that Login knows.
func signInSite(t *testing.T) string {
	t.Helper()
	form := func(inner string) string {
		return `<!doctype html><title>Sign in</title><form method=post>` + inner + `<button>Sign in</button></form>`
	}
	mux := http.NewServeMux()
	page := func(path string, h func(r *http.Request) string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, h(r))
		})
	}
	right := func(r *http.Request) bool {
		return r.PostFormValue("user") == "ada" && r.PostFormValue("pass") == secretWord
	}
	both := `<input name=user><input name=pass type=password>`
	page("/one", func(r *http.Request) string {
		if right(r) {
			return "<title>In</title>Welcome"
		}
		return form(both) + r.PostFormValue("user")
	})
	// Name first, then the password, then a code.
	page("/steps", func(r *http.Request) string {
		switch {
		case r.PostFormValue("code") == "123456":
			return "<title>In</title>Welcome"
		case right(r):
			return form(`<input name=code autocomplete=one-time-code>`)
		case r.PostFormValue("user") != "":
			return form(`<input type=hidden name=user value="` + r.PostFormValue("user") + `"><input name=pass type=password>`)
		}
		return form(`<input name=user autocomplete=username>`)
	})
	// No form element: a script listens for Enter and shows the refusal.
	page("/script", func(*http.Request) string {
		return `<!doctype html><title>App</title><input id=login placeholder="User name"><input id=p type=password>
<a onclick="p.type='text'" id=eye>show</a><p id=o></p><script>p.onkeydown = e => { if (e.key === 'Enter') o.textContent = 'refused' }</script>`
	})
	page("/new", func(*http.Request) string {
		return form(`<input name=user><input name=a type=password><input name=b type=password>`)
	})
	page("/plain", func(*http.Request) string {
		return `<!doctype html><title>News</title><input name=q placeholder=Search>`
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestLogin(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChromium(t))
	extraOptions = []chromedp.ExecAllocatorOption{chromedp.Flag("ignore-certificate-errors", true)}
	t.Cleanup(func() { super.shutdown(); extraOptions = nil })
	base := signInSite(t)
	ctx := context.Background()
	open := func(u string) {
		t.Helper()
		if _, err := exec2(t, ctx, "navigate", `{"url":"`+u+`"}`); err != nil {
			t.Fatal(err)
		}
	}
	var asked []string
	word, codes := secretWord, 0
	login := func() (map[string]any, error) {
		return System{}.Login(ctx, func(_ context.Context, site string) (string, string, error) {
			asked = append(asked, site)
			return "ada", word, nil
		}, func(context.Context) (string, error) { codes++; return "123456", nil })
	}
	left := func() string {
		t.Helper()
		v, err := run(super, chromedp.Evaluate[string](`[...document.querySelectorAll('input')].map(e => e.value).join('|') + document.body.innerText`))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	open(base + "/one")
	out, err := login()
	if err != nil || out["title"] != "In" || !slices.Equal(out["filled"].([]string), []string{"name", "password"}) {
		t.Fatalf("one form: %v, %v", out, err)
	}
	if want := strings.TrimPrefix(base, "https://"); !slices.Equal(asked, []string{want}) {
		t.Errorf("asked for %v, want %s", asked, want)
	}

	open(base + "/steps")
	out, err = login()
	if err != nil || out["title"] != "In" || codes != 1 || !slices.Equal(out["filled"].([]string), []string{"name", "password", "code"}) {
		t.Fatalf("in steps: %v, %d codes, %v", out, codes, err)
	}

	// Refused: the form is still there, the password is not.
	word = "wrong-" + secretWord
	for _, path := range []string{"/one", "/script"} {
		open(base + path)
		out, err = login()
		if err != nil || !strings.Contains(out["next"].(string), "still there") {
			t.Fatalf("%s refused: %v, %v", path, out, err)
		}
		if got := left(); strings.Contains(got, secretWord) || path == "/script" && !strings.Contains(got, "refused") {
			t.Errorf("%s: left on the page: %q", path, got)
		}
	}

	// Nothing is asked for where there is nothing to sign in to.
	asked = nil
	for path, want := range map[string]string{"/new": "new password", "/plain": "no sign-in form"} {
		open(base + path)
		if _, err := login(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
	open(liveSite(t))
	if _, err := login(); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("without https: %v", err)
	}
	if len(asked) != 0 {
		t.Errorf("a login was asked for: %v", asked)
	}

	// An error of the lookup arrives as it is, and nothing was filled in.
	none := errors.New("none stored")
	open(base + "/one")
	_, err = System{}.Login(ctx, func(context.Context, string) (string, string, error) { return "", "", none }, nil)
	if !errors.Is(err, none) || strings.Contains(left(), "ada") {
		t.Errorf("no login: %v, %q", err, left())
	}
}
