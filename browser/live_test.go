package browser

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image/jpeg"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

const livePage = `<!doctype html><meta name=viewport content="width=device-width"><title>Prices</title>
<style>body{margin:0;height:3000px;font:20px sans-serif}input,button,a{position:absolute;left:20px;width:200px;height:40px}</style>
<input id=q style="top:20px"><button id=b style="top:80px" onclick="document.title='clicked'">Go</button>
<a style="top:140px" href="/two">two</a>`

func liveSite(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/two" {
			_, _ = w.Write([]byte("<!doctype html><title>Two</title><h1>two"))
			return
		}
		_, _ = w.Write([]byte(livePage))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func frame(t *testing.T, w int) ([]byte, map[string]any) {
	t.Helper()
	b, meta, ok, err := (System{}).LiveFrame(context.Background(), w)
	if err != nil || !ok {
		t.Fatalf("LiveFrame: ok=%v err=%v", ok, err)
	}
	return b, meta
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 60; i++ {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timeout: " + what)
}

// TestLiveNoBrowser: looking at an agent without a browser says so and starts
// none.
func TestLiveNoBrowser(t *testing.T) {
	super.shutdown()
	if _, _, ok, err := (System{}).LiveFrame(context.Background(), 800); ok || err != nil {
		t.Fatalf("ok=%v err=%v, want neither", ok, err)
	}
	if err := (System{}).LiveInput(context.Background(), map[string]any{"type": "reload"}); err == nil {
		t.Fatal("an input without a browser must fail")
	}
	if super.browserCtx != nil {
		t.Fatal("looking started a browser")
	}
}

func TestLiveView(t *testing.T) {
	chrome := findChrome(t)
	t.Setenv("COVEY_BROWSER_CHROME_PATH", chrome)
	t.Cleanup(super.shutdown)
	url := liveSite(t)
	act := func(action string, p map[string]any) error {
		raw, _ := json.Marshal(p)
		_, err := (System{}).Execute(context.Background(), action, raw, target.Credential{})
		return err
	}
	in := func(e map[string]any) {
		t.Helper()
		if err := (System{}).LiveInput(context.Background(), e); err != nil {
			t.Fatalf("%v: %v", e, err)
		}
	}
	if err := act("navigate", map[string]any{"url": url}); err != nil {
		t.Fatal(err)
	}

	img, meta := frame(t, 720)
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(img))
	if err != nil || cfg.Width != 720 || cfg.Height < 300 {
		t.Fatalf("picture %dx%d, %v", cfg.Width, cfg.Height, err)
	}
	if meta["title"] != "Prices" || !strings.HasPrefix(meta["url"].(string), url) || meta["width"] != 1440.0 || meta["forward"] != false {
		t.Fatalf("meta %v", meta)
	}
	if p := os.Getenv("LIVE_FRAME"); p != "" {
		_ = os.WriteFile(p, img, 0o644)
	}

	// The agent's pointer.
	if err := act("click", map[string]any{"selector": "#b"}); err != nil {
		t.Fatal(err)
	}
	if _, m := frame(t, 720); m["x"] != 120.0 || m["y"] != 100.0 {
		t.Fatalf("pointer %v,%v", m["x"], m["y"])
	}

	// The person's hands: type, click a link, back, scroll, navigate.
	in(map[string]any{"type": "click", "x": 50.0, "y": 40.0})
	in(map[string]any{"type": "text", "text": "grüße"})
	in(map[string]any{"type": "key", "key": "Backspace"})
	if v, err := run(super, callWithArgs[string]("() => document.querySelector('#q').value")); err != nil || v != "grüß" {
		t.Fatalf("typed %q, %v", v, err)
	}
	in(map[string]any{"type": "scroll", "x": 300.0, "y": 300.0, "dy": 400.0})
	until(t, "scrolled", func() bool {
		y, _ := run(super, callWithArgs[float64]("() => scrollY"))
		return y > 300
	})
	in(map[string]any{"type": "scroll", "x": 300.0, "y": 300.0, "dy": -4000.0})
	until(t, "scrolled back", func() bool {
		y, _ := run(super, callWithArgs[float64]("() => scrollY"))
		return y == 0
	})
	in(map[string]any{"type": "click", "x": 50.0, "y": 160.0})
	title := func(want string) func() bool {
		return func() bool { _, m, _, _ := (System{}).LiveFrame(context.Background(), 300); return m["title"] == want }
	}
	until(t, "followed the link", title("Two"))
	in(map[string]any{"type": "back"})
	until(t, "went back", func() bool {
		_, m, _, _ := (System{}).LiveFrame(context.Background(), 300)
		return m["forward"] == true
	})
	in(map[string]any{"type": "navigate", "url": url + "/two"})
	until(t, "navigated", title("Two"))
	if err := (System{}).LiveInput(context.Background(), map[string]any{"type": "navigate", "url": "file:///etc/passwd"}); err == nil {
		t.Fatal("a file address must be refused")
	}

	// A look does not wait for an action that waits.
	t.Setenv("COVEY_BROWSER_TIMEOUT_SECS", "5")
	done := make(chan error, 1)
	go func() { done <- act("click", map[string]any{"selector": "#never"}) }()
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	frame(t, 720)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("the look waited %s for the action", d)
	}
	if err := <-done; err == nil {
		t.Fatal("the click on nothing succeeded")
	}
}

// TestLiveViewOfAPhone: the picture has at most the device pixels of the page, and a tap lands where it was aimed.
func TestLiveViewOfAPhone(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChrome(t))
	t.Cleanup(func() { super.shutdown(); super.sicht = Sicht{}; fit.choose(false) })
	ctx := context.Background()
	for _, a := range [][2]string{{"viewport", `{"preset":"phone"}`}, {"navigate", `{"url":"` + liveSite(t) + `"}`}} {
		if _, err := (System{}).Execute(ctx, a[0], json.RawMessage(a[1]), target.Credential{}); err != nil {
			t.Fatal(err)
		}
	}
	img, meta := frame(t, 1200)
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(img))
	if err != nil || cfg.Width != 1170 || meta["width"] != 390.0 {
		t.Fatalf("picture %d wide, page %v, %v", cfg.Width, meta["width"], err)
	}
	if err := (System{}).LiveInput(ctx, map[string]any{"type": "click", "x": 60.0, "y": 100.0}); err != nil {
		t.Fatal(err)
	}
	until(t, "tapped", func() bool { _, m, _, _ := (System{}).LiveFrame(ctx, 300); return m["title"] == "clicked" })
}

func findChrome(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("COVEY_BROWSER_CHROME_PATH"); p != "" {
		return p
	}
	for _, n := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	t.Skip("no chromium found")
	return ""
}

// TestLiveFit: the page takes the size of the window it is watched in, and has
// its own again when nobody asks any more. A size the agent chose stays.
func TestLiveFit(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChrome(t))
	old := fitFor
	fitFor = 700 * time.Millisecond
	super.shutdown()
	fit.choose(false)
	t.Cleanup(func() { super.shutdown(); super.sicht = Sicht{}; fit.choose(false); fitFor = old })
	ctx := target.WithWorkdir(context.Background(), t.TempDir())
	do := func(action, params string) map[string]any {
		t.Helper()
		out, err := (System{}).Execute(ctx, action, json.RawMessage(params), target.Credential{})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(out)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		return m
	}
	size := func(w, h float64) func() bool {
		return func() bool {
			_, m, _, _ := (System{}).LiveFrame(ctx, 2000)
			return m["width"] == w && m["height"] == h
		}
	}
	if err := (System{}).LiveFit(ctx, 700, 900, 2); err != nil {
		t.Fatalf("without a browser: %v", err)
	}
	do("navigate", `{"url":"`+liveSite(t)+`"}`)
	_, own := frame(t, 0)
	if err := (System{}).LiveFit(ctx, 700, 900, 2); err != nil {
		t.Fatal(err)
	}
	if _, m := frame(t, 0); m["width"] != 700.0 || m["height"] != 900.0 {
		t.Fatalf("fitted to %v×%v", m["width"], m["height"])
	}
	img, _ := frame(t, 2000)
	if cfg, _ := jpeg.DecodeConfig(bytes.NewReader(img)); cfg.Width != 1400 {
		t.Fatalf("picture %d wide", cfg.Width)
	}
	// What the agent sees says at which size.
	if v := do("screenshot", `{"to":"a.png"}`)["viewport"].(map[string]any); v["width"] != 700.0 {
		t.Fatalf("the screenshot says %v", v)
	}
	time.Sleep(fitFor)
	until(t, fmt.Sprintf("back from 700×900 to its own size %v×%v", own["width"], own["height"]), size(own["width"].(float64), own["height"].(float64)))

	do("viewport", `{"width":500,"height":600}`)
	if err := (System{}).LiveFit(ctx, 700, 900, 1); err != nil {
		t.Fatal(err)
	}
	if !size(500, 600)() {
		t.Fatal("a watcher changed the size the agent chose")
	}
}

// TestLivePointer: there is one from the start, it travels while somebody
// watches, and a click is told apart.
func TestLivePointer(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChrome(t))
	super.shutdown()
	t.Cleanup(super.shutdown)
	ctx := context.Background()
	in := func(e map[string]any) {
		t.Helper()
		if err := (System{}).LiveInput(ctx, e); err != nil {
			t.Fatalf("%v: %v", e, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><title>` + r.URL.Path + `</title><style>body{margin:0;height:3000px}div,a{position:absolute;width:200px;height:40px;left:20px}</style>
<div id=h style="top:0" onmouseenter="document.title='hover'" ondblclick="document.title='double'"></div>
<div id=d style="top:60px" onmousedown="this.x=event.x" onmouseup="document.title='from '+this.x+' to '+event.x"></div>
<a id=n style="top:120px" target=_blank href="/new">new</a>
<div draggable=true style="top:180px" ondragstart="event.dataTransfer.setData('text/plain','card')">card</div>
<div style="top:240px" ondragover="event.preventDefault()" ondrop="event.preventDefault();document.title='dropped '+event.dataTransfer.getData('text/plain')"></div>
<div id=far style="top:2500px" onclick="document.title='far'"></div>`))
	}))
	t.Cleanup(srv.Close)

	// A person's address opens the browser.
	in(map[string]any{"type": "navigate", "url": srv.URL + "/start"})
	title := func(want string) func() bool {
		return func() bool { _, m, _, _ := (System{}).LiveFrame(ctx, 300); return m["title"] == want }
	}
	until(t, "opened", func() bool { time.Sleep(100 * time.Millisecond); return title("/start")() })
	if _, m := frame(t, 300); m["x"] != m["width"].(float64)/2 || m["y"] != m["height"].(float64)/2 {
		t.Fatalf("the pointer starts at %v,%v", m["x"], m["y"])
	}
	if _, err := (System{}).Execute(ctx, "click", json.RawMessage(`{"selector":"#far"}`), target.Credential{}); err != nil {
		t.Fatal(err)
	}
	_, m := frame(t, 300)
	trail := m["trail"].([]map[string]any)
	last := trail[len(trail)-1]
	if m["title"] != "far" || len(trail) < 3 || last["click"] != true || trail[0]["click"] != false {
		t.Fatalf("%v: way %v", m["title"], trail)
	}
	if y := last["y"].(float64); y < 0 || y > 900 {
		t.Fatalf("the click is shown outside the picture: %v", y)
	}

	in(map[string]any{"type": "navigate", "url": srv.URL + "/two"})
	until(t, "navigated", title("/two"))
	in(map[string]any{"type": "move", "x": 60.0, "y": 20.0})
	until(t, "hovered", title("hover"))
	in(map[string]any{"type": "drag", "x": 30.0, "y": 80.0, "tx": 150.0, "ty": 80.0})
	until(t, "dragged", title("from 30 to 150"))
	in(map[string]any{"type": "click", "x": 60.0, "y": 20.0})
	in(map[string]any{"type": "click", "x": 60.0, "y": 20.0, "count": 2.0})
	until(t, "double click", title("double"))
	// The page's own drag and drop, brought to its end; and the mouse works
	// afterwards.
	in(map[string]any{"type": "drag", "x": 60.0, "y": 200.0, "tx": 60.0, "ty": 260.0})
	until(t, "dropped", title("dropped card"))
	// A link with a tab of its own stays in the one that is watched (#128).
	in(map[string]any{"type": "click", "x": 60.0, "y": 140.0})
	until(t, "followed the link", title("/new"))
}
