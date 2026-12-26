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

var person = map[string]string{
	"first_name": "Ada", "last_name": "Kranich", "company": "Example Ltd", "street": "Kranichweg 47 a", "postal_code": "50667",
	"city": "Köln", "country": "Deutschland", "phone": "+49 221 0000", "email": "ada@example.org", "birth_date": "1990-12-10",
}

func TestFillPerson(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChromium(t))
	extraOptions = []chromedp.ExecAllocatorOption{chromedp.Flag("ignore-certificate-errors", true)}
	t.Cleanup(func() { super.shutdown(); extraOptions = nil })
	var sent int
	pages := map[string]string{
		// By autocomplete, with a gift form of fewer fields beside it.
		"/auto": `<form method=post><input id=a autocomplete="shipping given-name"><input id=b autocomplete="shipping family-name">
			<input id=c autocomplete=street-address><input id=d autocomplete=postal-code><input id=e autocomplete=address-level2>
			<select id=f autocomplete=country><option value=""><option value=AT>Austria<option value=DE>Germany</select>
			<input id=g autocomplete=cc-number><button>Order</button></form><form><input id=h name=email></form>`,
		// By label, the house number apart, a date in parts.
		"/labels": `<form><label>Vorname* <input id=a></label><label>Name* <input id=b></label><label>Straße <input id=c></label>
			<label>Haus-Nr. <input id=d></label><label for=e>PLZ</label><input id=e maxlength=5><label>Ort <input id=f value=Bonn></label>
			<label>Telefon <input id=g type=tel></label><label>Benutzername <input id=h></label>
			<select id=i autocomplete=bday-day><option>1<option>10</select><select id=j autocomplete=bday-month><option value=1>Jan<option value=12>Dez</select><input id=k autocomplete=bday-year></form>`,
		"/one": `<input id=a name=fullName><input id=b placeholder="Straße und Hausnummer"><input id=c name=birthday placeholder=TT.MM.JJJJ><input id=d name=dateOfBirth>`,
		// What nobody sees is not asked for and not filled in.
		"/trap": `<form><input id=a name=first_name><input id=b name=phone style="position:absolute;left:-9999px"><input id=c name=email style="opacity:0">
			<div style="height:0;overflow:hidden"><input id=d name=city></div><input id=e name=street type=hidden><div aria-hidden=true><input id=f name=zip></div>
			<div style="opacity:0.01"><input id=g name=birthday type=date></div><input id=h name=company style="clip-path:inset(50%)"></form>`,
		"/none": `<form><input name=q placeholder=Search><input type=password></form>`,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			sent++
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<!doctype html><html lang=de><title>Form</title>"+pages[r.URL.Path])
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	open := func(path string) {
		t.Helper()
		if _, err := exec2(t, ctx, "navigate", fmt.Sprintf(`{"url":%q}`, srv.URL+path)); err != nil {
			t.Fatal(err)
		}
	}
	values := func() string {
		t.Helper()
		out, err := run(super, chromedp.Evaluate[string](
			`[...document.querySelectorAll('[id]')].map(e => e.id + '=' + e.value).join('|')`))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	var site string
	var asked []string
	give := func(_ context.Context, at string, fields []string) (map[string]string, error) {
		site, asked = at, fields
		out := map[string]string{}
		for _, f := range fields {
			out[f] = person[f]
		}
		return out, nil
	}
	set := func(v any) string { l := slices.Clone(v.([]string)); slices.Sort(l); return strings.Join(l, " ") }

	for _, c := range []struct{ path, want, filled, left string }{
		{"/auto", "a=Ada|b=Kranich|c=Kranichweg 47 a|d=50667|e=Köln|f=DE|g=|h=", "city country first_name last_name postal_code street", ""},
		{"/labels", "a=Ada|b=Kranich|c=Kranichweg|d=47 a|e=50667|f=Bonn|g=+49 221 0000|h=|i=10|j=12|k=1990",
			"birth_date first_name last_name phone postal_code street", "city"},
		{"/one", "a=Ada Kranich|b=Kranichweg 47 a|c=10.12.1990|d=", "first_name last_name street", "birth_date"},
		{"/trap", "a=Ada|b=|c=|d=|e=|f=|g=|h=", "first_name", ""},
	} {
		open(c.path)
		out, err := System{}.FillPerson(ctx, give)
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		if got := values(); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.path, got, c.want)
		}
		if f, l := set(out["filled"]), set(out["not_filled"]); f != c.filled || l != c.left {
			t.Errorf("%s: filled %q, left %q", c.path, f, l)
		}
		if s := fmt.Sprint(out); strings.Contains(s, "Kranich") || strings.Contains(s, "50667") {
			t.Errorf("%s: the answer tells the details: %s", c.path, s)
		}
		if "https://"+site != srv.URL {
			t.Errorf("asked for %q", site)
		}
	}
	if len(asked) != 1 {
		t.Errorf("a hidden field was asked for: %v", asked)
	}

	// Some are not given, or none may be: nothing appears on the page.
	open("/auto")
	out, err := System{}.FillPerson(ctx, func(context.Context, string, []string) (map[string]string, error) {
		return map[string]string{"first_name": "Ada"}, nil
	})
	if err != nil || set(out["missing"]) != "city country last_name postal_code street" || !strings.HasPrefix(values(), "a=Ada|b=|") {
		t.Errorf("%v, %v: %s", out, err, values())
	}
	no := errors.New("no")
	open("/auto")
	if _, err := (System{}).FillPerson(ctx, func(context.Context, string, []string) (map[string]string, error) { return nil, no }); !errors.Is(err, no) || strings.Contains(values(), "Ada") {
		t.Errorf("refused: %v, %s", err, values())
	}
	open("/none")
	if _, err := (System{}).FillPerson(ctx, give); err == nil {
		t.Error("a page without such a form was filled in")
	}
	if sent != 0 {
		t.Errorf("the form was sent %d times", sent)
	}
}
