package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chromedp/chromedp"
)

func TestSignUp(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChromium(t))
	extraOptions = []chromedp.ExecAllocatorOption{chromedp.Flag("ignore-certificate-errors", true)}
	t.Cleanup(func() { super.shutdown(); extraOptions = nil })
	const word = "Kiebitz-4711-Kranich"
	pages := map[string]string{
		"/twice": `<input name=first placeholder="First name"><input name=mail type=email value="ada@example.org"><input name=a type=password autocomplete=new-password><input name=b type=password autocomplete=new-password>`,
		"/empty": `<input name=mail type=email><input name=a type=password><input name=b type=password>`,
		"/user":  `<input name=mail type=email value="ada@example.org"><input name=user autocomplete=username value="ada"><input name=a type=password>`,
		"/later": `<p>ada@example.org</p><input name=a type=password autocomplete=new-password>`,
		// The browser itself does not send it while the box is not ticked.
		"/terms":  `<input name=mail type=email><input name=a type=password autocomplete=new-password><input id=t type=checkbox required>`,
		"/taken":  `<input name=mail type=email><input name=a type=password autocomplete=new-password><input type=hidden name=no value=1>`,
		"/short":  `<input name=mail type=email><input name=a type=password maxlength=12>`,
		"/change": `<input name=o type=password autocomplete=current-password><input name=a type=password autocomplete=new-password>`,
		"/none":   `<input name=mail type=email>`,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		form := "<!doctype html><title>Register</title><form method=post>" + pages[r.URL.Path] + "<button>Create</button></form>"
		if r.Method == http.MethodPost {
			if r.PostFormValue("no") != "" {
				_, _ = fmt.Fprint(w, form+"There is an account already")
				return
			}
			b := r.PostFormValue("b")
			_, _ = fmt.Fprintf(w, "<title>Welcome</title>%s %s %t", r.PostFormValue("mail"), r.PostFormValue("user"), r.PostFormValue("a") == word && (b == "" || b == word))
			return
		}
		_, _ = fmt.Fprint(w, form)
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	asked, typed := 0, ""
	signUp := func(path string, no error) (map[string]any, bool, error) {
		t.Helper()
		if path != "" {
			if _, err := exec2(t, ctx, "navigate", `{"url":"`+srv.URL+path+`"}`); err != nil {
				t.Fatal(err)
			}
		}
		asked = 0
		return System{}.SignUp(ctx, func(_ context.Context, site, name string) (string, string, error) {
			if asked++; site != strings.TrimPrefix(srv.URL, "https://") {
				t.Errorf("asked for %s", site)
			}
			if typed = name; name == "" {
				name = "mia@agents.test"
			}
			return name, word, no
		})
	}
	page := func() string {
		t.Helper()
		v, err := run(super, chromedp.Evaluate[string](`document.body.innerText + '|' + [...document.querySelectorAll('input')].map(e => e.value).join('|')`))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	for path, want := range map[string]struct{ name, says string }{
		"/twice": {"ada@example.org", "ada@example.org true"},
		"/empty": {"mia@agents.test", "mia@agents.test true"},
		"/user":  {"ada", "ada@example.org ada true"},
		"/later": {"mia@agents.test", "true"},
	} {
		out, sent, err := signUp(path, nil)
		if got := page(); err != nil || !sent || out["form_gone"] != true || out["username"] != want.name || !strings.Contains(got, want.says) {
			t.Errorf("%s: %v, sent %t, %v; the page: %s", path, out, sent, err, got)
		}
	}

	// Refused by the site or by the browser: said so, no password stays behind,
	// and once it is corrected it goes through.
	out, _, err := signUp("/taken", nil)
	if got := page(); err != nil || out["form_gone"] != nil || !strings.Contains(got, "already") || strings.Contains(got, word) {
		t.Errorf("taken: %v, %v; the page: %s", out, err, got)
	}
	out, _, err = signUp("/terms", nil)
	if got := page(); err != nil || out["form_gone"] != nil || strings.Contains(got, word) {
		t.Errorf("terms: %v, %v; the page: %s", out, err, got)
	}
	if _, err := exec2(t, ctx, "click", `{"selector":"#t"}`); err != nil {
		t.Fatal(err)
	}
	if out, _, err = signUp("", nil); err != nil || out["form_gone"] != true || typed != "mia@agents.test" || !strings.Contains(page(), "true") {
		t.Errorf("terms accepted: %v, %v; the page: %s", out, err, page())
	}

	for _, path := range []string{"/change", "/none"} {
		if _, sent, err := signUp(path, nil); err == nil || sent || asked != 0 {
			t.Errorf("%s: sent %t, asked %d times, %v", path, sent, asked, err)
		}
	}
	if _, sent, err := signUp("/short", nil); err == nil || sent || !strings.Contains(err.Error(), "12 characters") || strings.Contains(page(), word) {
		t.Errorf("short: sent %t, %v", sent, err)
	}
	no := errors.New("not today")
	if _, sent, err := signUp("/twice", no); !errors.Is(err, no) || sent {
		t.Errorf("a refusal came back as %v, sent %t", err, sent)
	}
}
