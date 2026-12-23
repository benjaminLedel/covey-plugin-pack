package browser

import (
	"bytes"
	"context"
	"encoding/json"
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

// TestLiveViewOfAPhone: at three device pixels per point the picture keeps
// the size asked for, and a tap lands where it was aimed.
func TestLiveViewOfAPhone(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChrome(t))
	t.Cleanup(func() { super.shutdown(); super.sicht = Sicht{} })
	ctx := context.Background()
	for _, a := range [][2]string{{"viewport", `{"preset":"phone"}`}, {"navigate", `{"url":"` + liveSite(t) + `"}`}} {
		if _, err := (System{}).Execute(ctx, a[0], json.RawMessage(a[1]), target.Credential{}); err != nil {
			t.Fatal(err)
		}
	}
	img, meta := frame(t, 1200)
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(img))
	if err != nil || cfg.Width != 390 || meta["width"] != 390.0 {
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
