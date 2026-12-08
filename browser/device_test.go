package browser

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

func TestParseKey(t *testing.T) {
	cases := []struct {
		spec string
		key  string
		mods int
		bad  bool
	}{
		{spec: "Enter", key: kb.Enter},
		{spec: "esc", key: kb.Escape},
		{spec: "Shift+Tab", key: kb.Tab, mods: 1},
		{spec: "Ctrl+Shift+a", key: "a", mods: 2},
		{spec: "x", key: "x"},
		{spec: "+", key: "+"},
		{spec: "Shift++", key: "+", mods: 1},
		{spec: "", bad: true},
		{spec: "Hyper+a", bad: true},
		{spec: "F13", bad: true},
	}
	for _, c := range cases {
		key, mods, err := parseKey(c.spec)
		if c.bad {
			if err == nil {
				t.Errorf("%q has to be refused", c.spec)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", c.spec, err)
			continue
		}
		if key != c.key || len(mods) != c.mods {
			t.Errorf("%q gives key %q with %d modifiers, want %q with %d", c.spec, key, len(mods), c.key, c.mods)
		}
	}
}

func TestMergeEmulation(t *testing.T) {
	str := func(s string) *string { return &s }
	yes := true

	e, err := mergeEmulation(Emulation{}, emulationParams{ColorScheme: str("Dark"), ReducedMotion: &yes, Locale: str("de_DE"), Timezone: str("Europe/Berlin")})
	if err != nil {
		t.Fatal(err)
	}
	if e.ColorScheme != "dark" || !e.ReducedMotion || e.Locale != "de-DE" || e.Timezone != "Europe/Berlin" {
		t.Fatalf("not merged as given: %+v", e)
	}
	// A field that is left out stays; an empty one is turned off.
	e2, err := mergeEmulation(e, emulationParams{ColorScheme: str("")})
	if err != nil {
		t.Fatal(err)
	}
	if e2.ColorScheme != "" || !e2.ReducedMotion || e2.Locale != "de-DE" {
		t.Fatalf("leaving out has to keep, empty has to clear: %+v", e2)
	}
	e3, err := mergeEmulation(e, emulationParams{Reset: true, Contrast: str("more")})
	if err != nil {
		t.Fatal(err)
	}
	if (e3 != Emulation{Contrast: "more"}) {
		t.Fatalf("reset has to start from nothing: %+v", e3)
	}
	for _, p := range []emulationParams{
		{ColorScheme: str("sepia")},
		{Vision: str("colourblind")},
		{Locale: str("de DE; drop table")},
		{Timezone: str("../etc/passwd")},
	} {
		if _, err := mergeEmulation(Emulation{}, p); err == nil {
			t.Errorf("%+v has to be refused", p)
		}
	}
}

func TestUserAgentFor(t *testing.T) {
	base := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.6778.85 Safari/537.36"
	if ua, meta := userAgentFor(base, sichten["desktop"]); ua != base || meta != nil {
		t.Fatalf("a desktop keeps the browser's own user agent: %q", ua)
	}
	ua, meta := userAgentFor(base, sichten["phone"])
	if !strings.Contains(ua, "Android") || !strings.Contains(ua, "Chrome/131.0.6778.85 Mobile") || meta == nil || !meta.Mobile {
		t.Fatalf("a phone is an Android phone with the browser's version: %q %+v", ua, meta)
	}
	ua, meta = userAgentFor(base, sichten["tablet"])
	if strings.Contains(ua, "Mobile") || meta == nil || meta.Mobile || meta.FormFactors[0] != "Tablet" {
		t.Fatalf("a tablet carries no Mobile token: %q %+v", ua, meta)
	}
}

func TestPageLogIsBounded(t *testing.T) {
	var l pageLog
	for i := 0; i < pageLogMax+5; i++ {
		l.add(Problem{Kind: "console", Text: strings.Repeat("x", problemTextMax+10)})
	}
	if l.count() != pageLogMax+5 {
		t.Fatalf("count has to count everything that arrived: %d", l.count())
	}
	items, dropped := l.drain()
	if len(items) != pageLogMax || dropped != 5 {
		t.Fatalf("kept %d, dropped %d", len(items), dropped)
	}
	if len(items[0].Text) > problemTextMax+len("…") {
		t.Fatalf("a message has to be cut: %d", len(items[0].Text))
	}
	if items, _ := l.drain(); len(items) != 0 {
		t.Fatal("drain has to forget what it handed out")
	}
	if shortURL("https://x.example/static/js/app.3f2a.js?v=1") != "app.3f2a.js" {
		t.Fatal("shortURL keeps the last segment")
	}
}

// probePage writes what it sees of its device into #probe when it loads.
const probePage = `<!doctype html><html><head><meta name="viewport" content="width=device-width"><title>probe</title><style>#probe{word-break:break-all}</style></head><body>
<div id="probe"></div>
<script>document.getElementById('probe').innerText = JSON.stringify({
  width: document.documentElement.clientWidth,
  ua: navigator.userAgent,
  coarse: matchMedia('(pointer: coarse)').matches,
  touch: navigator.maxTouchPoints,
  landscape: matchMedia('(orientation: landscape)').matches,
  dark: matchMedia('(prefers-color-scheme: dark)').matches,
  reduce: matchMedia('(prefers-reduced-motion: reduce)').matches,
  language: navigator.language,
  zone: Intl.DateTimeFormat().resolvedOptions().timeZone
});</script></body></html>`

type probe struct {
	Width     int    `json:"width"`
	UA        string `json:"ua"`
	Coarse    bool   `json:"coarse"`
	Touch     int    `json:"touch"`
	Landscape bool   `json:"landscape"`
	Dark      bool   `json:"dark"`
	Reduce    bool   `json:"reduce"`
	Language  string `json:"language"`
	Zone      string `json:"zone"`
}

func readProbe(t *testing.T, ctx context.Context, url string) probe {
	t.Helper()
	if _, err := exec2(t, ctx, "navigate", `{"url":"`+url+`"}`); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	out, err := exec2(t, ctx, "content", `{"selector":"#probe"}`)
	if err != nil {
		t.Fatalf("content: %v", err)
	}
	var p probe
	if err := json.Unmarshal([]byte(out.(map[string]any)["text"].(string)), &p); err != nil {
		t.Fatalf("probe: %v", err)
	}
	return p
}

func TestBrowserEmulatesDevices(t *testing.T) {
	chrome := findChromium(t)
	t.Setenv("COVEY_BROWSER_CHROME_PATH", chrome)
	t.Cleanup(super.shutdown)
	t.Cleanup(func() { super.sicht, super.emu = Sicht{}, Emulation{} })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/wide" {
			_, _ = w.Write([]byte(`<!doctype html><html><head><meta name="viewport" content="width=device-width"></head><body><div style="width:800px">zu breit</div></body></html>`))
			return
		}
		_, _ = w.Write([]byte(probePage))
	}))
	t.Cleanup(srv.Close)
	ctx := target.WithWorkdir(context.Background(), t.TempDir())

	// A phone is a phone, not a narrow desktop.
	if _, err := exec2(t, ctx, "viewport", `{"preset":"phone"}`); err != nil {
		t.Fatal(err)
	}
	p := readProbe(t, ctx, srv.URL)
	if p.Width != 390 || !p.Coarse || p.Touch == 0 || !strings.Contains(p.UA, "Android") || p.Landscape {
		t.Fatalf("phone: %+v", p)
	}

	// The picture is in CSS pixels unless asked otherwise.
	out, err := exec2(t, ctx, "screenshot", `{"to":"css.png"}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.(map[string]any)["image"]; got != "390x844" {
		t.Fatalf("a phone screenshot has to be 390x844 CSS pixels, is %v", got)
	}
	out, err = exec2(t, ctx, "screenshot", `{"to":"hires.png","hires":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.(map[string]any)["image"]; got != "1170x2532" {
		t.Fatalf("hires has to keep the device pixels, is %v", got)
	}

	if _, ok := out.(map[string]any)["zoomed_out"]; ok {
		t.Fatalf("a page that fits must not be reported as zoomed out: %v", out)
	}

	// A page wider than the phone is shrunk to fit; the picture shows the
	// screen, and the result says why it looks so small.
	if _, err := exec2(t, ctx, "navigate", `{"url":"`+srv.URL+`/wide"}`); err != nil {
		t.Fatal(err)
	}
	out, err = exec2(t, ctx, "screenshot", `{"to":"wide.png"}`)
	if err != nil {
		t.Fatal(err)
	}
	if m := out.(map[string]any); m["image"] != "390x844" || m["zoomed_out"] == nil {
		t.Fatalf("an overflowing page: %v", m)
	}

	if _, err := exec2(t, ctx, "viewport", `{"preset":"phone-landscape"}`); err != nil {
		t.Fatal(err)
	}
	if p := readProbe(t, ctx, srv.URL); !p.Landscape || p.Width != 844 {
		t.Fatalf("phone-landscape: %+v", p)
	}

	// Back on the desktop, nothing of the phone is left.
	if _, err := exec2(t, ctx, "viewport", `{"preset":"desktop"}`); err != nil {
		t.Fatal(err)
	}
	p = readProbe(t, ctx, srv.URL)
	if p.Width != 1440 || p.Coarse || p.Touch != 0 || strings.Contains(p.UA, "Android") {
		t.Fatalf("desktop after phone: %+v", p)
	}

	// What the page is told about its user. The machine running the test
	// has its own defaults (dark mode, a language, a zone), so the emulation
	// asks for the opposite of what it finds and reset has to bring that back.
	base := p
	scheme := "dark"
	if base.Dark {
		scheme = "light"
	}
	if _, err := exec2(t, ctx, "emulate", `{"color_scheme":"`+scheme+`","reduced_motion":true,"locale":"fr-CA","timezone":"Asia/Tokyo"}`); err != nil {
		t.Fatal(err)
	}
	p = readProbe(t, ctx, srv.URL)
	if p.Dark == base.Dark || !p.Reduce || p.Language != "fr-CA" || p.Zone != "Asia/Tokyo" {
		t.Fatalf("emulate: %+v (machine: %+v)", p, base)
	}
	// The emulation survives a change of the window size.
	if _, err := exec2(t, ctx, "viewport", `{"preset":"tablet"}`); err != nil {
		t.Fatal(err)
	}
	if p := readProbe(t, ctx, srv.URL); p.Dark == base.Dark || p.Language != "fr-CA" || !p.Coarse {
		t.Fatalf("tablet keeps the emulation: %+v", p)
	}
	if _, err := exec2(t, ctx, "emulate", `{"reset":true}`); err != nil {
		t.Fatal(err)
	}
	if p := readProbe(t, ctx, srv.URL); p.Dark != base.Dark || p.Reduce != base.Reduce || p.Language != base.Language || p.Zone != base.Zone {
		t.Fatalf("reset: %+v (machine: %+v)", p, base)
	}
}

const interactPage = `<!doctype html><html><head><title>interact</title>
<style>#menu{display:none;position:absolute} #trigger:hover + #menu, #menu:hover{display:block} .tall{height:3000px}</style></head><body>
<button id="trigger">Menü</button><div id="menu">Geheimes Menü</div>
<select id="land" onchange="document.getElementById('chosen').innerText='gewählt:'+this.value">
  <option value="">bitte wählen</option><option value="de">Deutschland</option><option value="at">Österreich</option>
</select><div id="chosen"></div>
<input id="feld" onkeydown="if(event.key==='Enter')document.getElementById('enter').innerText='enter:'+this.value">
<div id="enter"></div>
<div id="liste" style="height:100px;overflow:auto"><div style="height:1000px">lang</div></div>
<button id="kaputt" onclick="console.error('kaputt geklickt'); fetch('/fehlt'); setTimeout(()=>{throw new Error('ungefangen')},0)">Kaputt</button>
<div class="tall"></div><div id="ende">Ende</div>
</body></html>`

func TestBrowserInteracts(t *testing.T) {
	chrome := findChromium(t)
	t.Setenv("COVEY_BROWSER_CHROME_PATH", chrome)
	t.Cleanup(super.shutdown)
	t.Cleanup(func() { super.sicht, super.emu = Sicht{}, Emulation{} })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(interactPage))
	}))
	t.Cleanup(srv.Close)
	ctx := target.WithWorkdir(context.Background(), t.TempDir())

	if _, err := exec2(t, ctx, "navigate", `{"url":"`+srv.URL+`"}`); err != nil {
		t.Fatal(err)
	}
	_, _ = exec2(t, ctx, "console", `{}`) // whatever loading the page reported

	text := func(sel string) string {
		t.Helper()
		out, err := run(super, chromedp.Evaluate[string](`(document.querySelector('`+sel+`')||{}).innerText||''`))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// hover opens what only opens on hover.
	if err := hover(`#trigger`); err != nil {
		t.Fatal(err)
	}
	visible, err := run(super, chromedp.Evaluate[bool](`getComputedStyle(document.getElementById('menu')).display !== 'none'`))
	if err != nil || !visible {
		t.Fatalf("hover did not open the menu: %v %v", visible, err)
	}

	// select by label fires change.
	if _, err := exec2(t, ctx, "select", `{"selector":"#land","option":"Österreich"}`); err != nil {
		t.Fatal(err)
	}
	if got := text("#chosen"); got != "gewählt:at" {
		t.Fatalf("select: %q", got)
	}
	if _, err := exec2(t, ctx, "select", `{"selector":"#land","option":"Schweiz"}`); err == nil || !strings.Contains(err.Error(), "Deutschland") {
		t.Fatalf("an unknown option has to name the ones there are: %v", err)
	}
	if _, err := exec2(t, ctx, "select", `{"selector":"#feld","option":"x"}`); err == nil {
		t.Fatal("select on an input has to be refused")
	}

	// press sends a key to an element.
	if _, err := exec2(t, ctx, "type", `{"selector":"#feld","text":"hallo"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := exec2(t, ctx, "press", `{"selector":"#feld","key":"Enter"}`); err != nil {
		t.Fatal(err)
	}
	if got := text("#enter"); got != "enter:hallo" {
		t.Fatalf("press: %q", got)
	}

	// scroll the page, to an edge, inside an element.
	out, err := exec2(t, ctx, "scroll", `{"edge":"bottom"}`)
	if err != nil {
		t.Fatal(err)
	}
	if out.(map[string]any)["at_end"] != true {
		t.Fatalf("scroll to bottom: %v", out)
	}
	out, err = exec2(t, ctx, "scroll", `{"selector":"#liste","by":300}`)
	if err != nil {
		t.Fatal(err)
	}
	if m := out.(map[string]any); m["element"] != true || m["scroll_y"].(float64) != 300 {
		t.Fatalf("scroll inside: %v", m)
	}
	if _, err := exec2(t, ctx, "scroll", `{"edge":"middle"}`); err == nil {
		t.Fatal("an unknown edge has to be refused")
	}

	// What goes wrong shows up in console and in the action's result.
	if _, err := exec2(t, ctx, "click", `{"selector":"#kaputt"}`); err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for i := 0; i < 20 && len(kinds) < 3; i++ {
		time.Sleep(100 * time.Millisecond)
		got, err := exec2(t, ctx, "console", `{}`)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range got.(map[string]any)["problems"].([]Problem) {
			kinds = append(kinds, p.Kind)
			if p.Kind == "http_error" && (p.Status != 404 || !strings.HasSuffix(p.URL, "/fehlt")) {
				t.Fatalf("http_error without status or url: %+v", p)
			}
		}
	}
	joined := strings.Join(kinds, ",")
	for _, want := range []string{"console", "http_error", "exception"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("console misses %s: %v", want, kinds)
		}
	}
}
