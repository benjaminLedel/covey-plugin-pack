package browser

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// The live view: a person watches the page the agent has open, and may act on
// it themselves. It is not an action of the agent — nothing here is offered in
// PromptDoc or reachable through Execute. The daemon calls it on behalf of
// the control plane, which has decided that the person may.
//
// The methods use basic types only, so that a daemon can ask for them with an
// interface of its own and a plugin without them is simply one that cannot be
// watched.
//
// None of it goes through the manager's lock. An action holds that lock until
// it is through, up to 45 seconds while it waits for an element, and that wait
// is exactly what somebody watching wants to see. DevTools answers commands of
// one target independently of each other, so a picture beside a waiting click
// is safe.

// liveTimeout bounds one look or one input. A page that cannot be drawn in
// this time is busy; the next look finds it.
const liveTimeout = 4 * time.Second

// errNoBrowser: there is no browser, and looking does not start one.
var errNoBrowser = errors.New("no browser is open")

// point is a place on the page, in CSS pixels of the visible area.
type point struct{ x, y float64 }

// view is what the live view reads without the manager's lock.
type view struct {
	mu  sync.Mutex
	ctx context.Context
	// at is where the pointer was last, the agent's or the person's.
	at    point
	known bool
}

var live view

// open binds the live view to a browser that has started, or unbinds it (nil).
func (v *view) open(ctx context.Context) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.ctx, v.known = ctx, false
}

func (v *view) context() (context.Context, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.ctx, v.ctx != nil && v.ctx.Err() == nil
}

func (v *view) point(x, y float64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.at, v.known = point{x, y}, true
}

func (v *view) pointer() (point, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.at, v.known
}

// look runs an action beside whatever the agent is doing. It ends with ctx or
// after liveTimeout, whichever comes first.
func look[T any](ctx context.Context, a chromedp.Action[T]) (T, error) {
	var zero T
	bctx, ok := live.context()
	if !ok {
		return zero, errNoBrowser
	}
	run, cancel := context.WithTimeout(bctx, liveTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	return chromedp.Run(run, a)
}

// LiveFrame is a picture of the page the agent has open: a JPEG of the visible
// area, at most maxWidth pixels wide, and what belongs to it — url, title,
// width and height of the visible area in CSS pixels (the coordinates
// LiveInput takes), back and forward (whether there is somewhere to go), and
// x/y of the pointer where one is known.
//
// ok is false when no browser is open. Looking never starts one.
func (System) LiveFrame(ctx context.Context, maxWidth int) (jpeg []byte, meta map[string]any, ok bool, err error) {
	if _, open := live.context(); !open {
		return nil, nil, false, nil
	}
	meta = map[string]any{}
	jpeg, err = look(ctx, func(ctx context.Context, t *chromedp.Target) ([]byte, error) {
		hist, err := cdp.Call(ctx, t, page.GetNavigationHistory, cdp.Empty{})
		if err != nil {
			return nil, err
		}
		if i := int(hist.CurrentIndex); i >= 0 && i < len(hist.Entries) {
			meta["url"], meta["title"] = hist.Entries[i].URL, hist.Entries[i].Title
			meta["back"], meta["forward"] = i > 0, i < len(hist.Entries)-1
		}
		m, err := cdp.Call(ctx, t, page.GetLayoutMetrics, cdp.Empty{})
		if err != nil {
			return nil, err
		}
		v := m.CSSVisualViewport
		if v == nil || v.ClientWidth <= 0 || v.ClientHeight <= 0 {
			return nil, errors.New("the page has no visible area")
		}
		meta["width"], meta["height"] = v.ClientWidth, v.ClientHeight
		dpr := super.liveScale()
		// Output pixels = clip × scale × device pixel ratio; never enlarged.
		scale := 1.0
		if maxWidth > 0 && v.ClientWidth > float64(maxWidth) {
			scale = float64(maxWidth) / v.ClientWidth
		}
		r, err := cdp.Call(ctx, t, page.CaptureScreenshot, page.CaptureScreenshotParams{
			Format:           page.CaptureScreenshotFormatJpeg,
			Quality:          ptrTo(int64(70)),
			FromSurface:      ptrTo(true),
			OptimizeForSpeed: ptrTo(true),
			Clip: &page.Viewport{X: v.PageX, Y: v.PageY, Width: v.ClientWidth, Height: v.ClientHeight,
				Scale: scale / dpr},
		})
		if err != nil {
			return nil, err
		}
		return r.Data, nil
	})
	if errors.Is(err, errNoBrowser) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, true, err
	}
	if p, known := live.pointer(); known {
		meta["x"], meta["y"] = p.x, p.y
	}
	return jpeg, meta, true, nil
}

// LiveInput is one act of a person on the page. event["type"] is one of
//
//	click     x, y
//	scroll    x, y, dx, dy
//	text      text — inserted where the focus is
//	key       key — "Enter", "Shift+Tab", … as in the press action
//	navigate  url — http and https only, as for the agent
//	back, forward, reload
//
// Coordinates are those of LiveFrame. The page's traffic takes the way it
// always takes; there is no second one for a person.
func (System) LiveInput(ctx context.Context, event map[string]any) error {
	num := func(k string) float64 { f, _ := event[k].(float64); return f }
	str := func(k string) string { s, _ := event[k].(string); return s }
	x, y := num("x"), num("y")
	void := func(a chromedp.Action[chromedp.Void]) error { _, err := look(ctx, a); return err }

	switch typ := str("type"); typ {
	case "click":
		if err := void(mouse(input.DispatchMouseEventTypeMouseMoved, x, y, 0, 0, 0)); err != nil {
			return err
		}
		live.point(x, y)
		if err := void(mouse(input.DispatchMouseEventTypeMousePressed, x, y, 1, 0, 0)); err != nil {
			return err
		}
		return void(mouse(input.DispatchMouseEventTypeMouseReleased, x, y, 1, 0, 0))
	case "scroll":
		live.point(x, y)
		return void(mouse(input.DispatchMouseEventTypeMouseWheel, x, y, 0, num("dx"), num("dy")))
	case "text":
		if str("text") == "" {
			return nil
		}
		return void(func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
			_, err := cdp.Call(ctx, t, input.InsertText, input.InsertTextParams{Text: str("text")})
			return chromedp.Void{}, err
		})
	case "key":
		k, mods, err := parseKey(str("key"))
		if err != nil {
			return err
		}
		return void(chromedp.KeyEvent(k, chromedp.KeyModifiers(mods...)))
	case "navigate":
		u, err := cleanURL(str("url"))
		if err != nil {
			return err
		}
		return void(func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
			// The command only: a person watches the page load, and need not
			// wait for it here.
			r, err := cdp.Call(ctx, t, page.Navigate, page.NavigateParams{URL: u})
			if err == nil && r.ErrorText != "" {
				err = errors.New(r.ErrorText)
			}
			return chromedp.Void{}, err
		})
	case "back", "forward":
		step := 1
		if typ == "back" {
			step = -1
		}
		return void(func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
			h, err := cdp.Call(ctx, t, page.GetNavigationHistory, cdp.Empty{})
			if err != nil {
				return chromedp.Void{}, err
			}
			i := int(h.CurrentIndex) + step
			if i < 0 || i >= len(h.Entries) {
				return chromedp.Void{}, nil
			}
			_, err = cdp.Call(ctx, t, page.NavigateToHistoryEntry,
				page.NavigateToHistoryEntryParams{EntryID: h.Entries[i].ID})
			return chromedp.Void{}, err
		})
	case "reload":
		return void(func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
			_, err := cdp.Call(ctx, t, page.Reload, page.ReloadParams{})
			return chromedp.Void{}, err
		})
	default:
		return fmt.Errorf("unknown input %q", strings.TrimSpace(typ))
	}
}

// mouse sends one mouse event. As a plain command and not through the typed
// parameters: those leave a zero out, and a wheel event wants both deltas.
func mouse(typ input.DispatchMouseEventType, x, y float64, clicks int64, dx, dy float64) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
		p := map[string]any{"type": string(typ), "x": x, "y": y, "deltaX": dx, "deltaY": dy}
		if clicks > 0 {
			p["button"], p["clickCount"] = string(input.MouseButtonLeft), clicks
		}
		return chromedp.Void{}, t.Call(ctx, input.CommandDispatchMouseEvent, p, nil)
	}
}

// pointAt remembers where an action of the agent is about to land, for the
// pointer in the live view. Best effort and quick: an element that is not
// there yet leaves the pointer where it was, and the action itself waits for
// it as before.
func pointAt(css string) {
	r, err := look(context.Background(), callWithArgs[[]float64](`(s) => {
		const e = document.querySelector(s);
		if (!e) return [];
		const r = e.getBoundingClientRect();
		return r.width && r.height ? [r.left + r.width / 2, r.top + r.height / 2] : [];
	}`, css))
	if err == nil && len(r) == 2 {
		live.point(r[0], r[1])
	}
}
