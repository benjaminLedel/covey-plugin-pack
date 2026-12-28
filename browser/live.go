package browser

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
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

// step is one place the pointer went to. n counts up, so that whoever watches
// knows which ones they have shown already.
type step struct {
	point
	n     int64
	click bool
	at    time.Time
}

const (
	// watchedFor: after a look, somebody counts as watching for this long.
	watchedFor = 3 * time.Second
	// A step is handed out for trailFor, at most trailMax of them.
	trailFor = 4 * time.Second
	trailMax = 40
	// The pointer's way to its target while somebody watches.
	glideTime  = 280 * time.Millisecond
	glideSteps = 14
)

// fitFor is how long the page keeps the size of a watcher's window after they
// asked for it last.
var fitFor = 15 * time.Second

// view is what the live view reads without the manager's lock.
type view struct {
	mu  sync.Mutex
	ctx context.Context
	// at is where the pointer was last, the agent's or the person's.
	at     point
	known  bool
	trail  []step
	n      int64
	looked time.Time
}

var live view

// open binds the live view to a browser that has started, or unbinds it (nil).
func (v *view) open(ctx context.Context) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.ctx, v.known, v.trail = ctx, false, nil
}

func (v *view) context() (context.Context, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.ctx, v.ctx != nil && v.ctx.Err() == nil
}

func (v *view) point(x, y float64) { v.step(x, y, false) }

func (v *view) step(x, y float64, click bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.at, v.known = point{x, y}, true
	v.n++
	if len(v.trail) >= trailMax {
		v.trail = v.trail[1:]
	}
	v.trail = append(v.trail, step{point: v.at, n: v.n, click: click, at: time.Now()})
}

// recent is the way of the pointer in the last seconds.
func (v *view) recent() []map[string]any {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := []map[string]any{}
	for _, s := range v.trail {
		if time.Since(s.at) < trailFor {
			out = append(out, map[string]any{"n": s.n, "x": s.x, "y": s.y, "click": s.click})
		}
	}
	return out
}

// watched: somebody has looked a moment ago.
func (v *view) watched() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return time.Since(v.looked) < watchedFor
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

// still is the picture shown while a card stands on the page: nobody watching
// is to read it, and the picture is kept and passed on.
var still struct {
	// shot is held while a picture is taken, so that none is under way when the
	// first digit appears.
	shot sync.Mutex
	on   bool
	jpeg []byte
	meta map[string]any
}

// freeze keeps showing the last picture until the returned function is called.
func freeze() func() {
	still.shot.Lock()
	defer still.shot.Unlock()
	still.on = true
	return func() {
		still.shot.Lock()
		defer still.shot.Unlock()
		still.on = false
	}
}

// LiveFrame is a picture of the page the agent has open: a JPEG of the visible
// area, at most maxWidth pixels wide, and what belongs to it — url, title,
// width and height of the visible area in CSS pixels (the coordinates
// LiveInput takes), back and forward (whether there is somewhere to go), x/y of
// the pointer, and trail, its way in the last seconds: n (counting up), x, y
// and whether it clicked there.
//
// ok is false when no browser is open. Looking never starts one. While Pay has
// a card on the page, the last picture before that is given.
func (System) LiveFrame(ctx context.Context, maxWidth int) (jpeg []byte, meta map[string]any, ok bool, err error) {
	still.shot.Lock()
	defer still.shot.Unlock()
	if _, open := live.context(); !open {
		still.jpeg, still.meta = nil, nil
		return nil, nil, false, nil
	}
	if still.on {
		if still.jpeg == nil {
			return nil, nil, true, errors.New("a payment is being made; there is a picture again in a moment")
		}
		return still.jpeg, maps.Clone(still.meta), true, nil
	}
	live.mu.Lock()
	live.looked = time.Now()
	live.mu.Unlock()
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
		// Output pixels = clip × scale × device pixel ratio; never more than the
		// page is drawn with.
		wide := v.ClientWidth
		if maxWidth > 0 {
			wide = min(float64(maxWidth), v.ClientWidth*dpr)
		}
		scale := wide / v.ClientWidth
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
	p, known := live.pointer()
	if !known {
		// It has been nowhere yet: the middle, so that there is one to follow.
		w, _ := meta["width"].(float64)
		h, _ := meta["height"].(float64)
		p = point{w / 2, h / 2}
	}
	meta["x"], meta["y"], meta["trail"] = p.x, p.y, live.recent()
	still.jpeg, still.meta = jpeg, maps.Clone(meta)
	return jpeg, meta, true, nil
}

// LiveInput is one act of a person on the page. event["type"] is one of
//
//	move      x, y — hovering
//	click     x, y, count — count 2 is a double click
//	drag      x, y, tx, ty — pressed at the first place, released at the second
//	scroll    x, y, dx, dy
//	text      text — inserted where the focus is
//	key       key — "Enter", "Shift+Tab", … as in the press action
//	navigate  url — http and https only, as for the agent; opens a browser
//	          where none is open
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
	case "move":
		live.point(x, y)
		return void(mouse(input.DispatchMouseEventTypeMouseMoved, x, y, 0, 0, 0))
	case "click":
		if err := void(mouse(input.DispatchMouseEventTypeMouseMoved, x, y, 0, 0, 0)); err != nil {
			return err
		}
		live.step(x, y, true)
		count := min(max(int64(num("count")), 1), 3)
		if err := void(mouse(input.DispatchMouseEventTypeMousePressed, x, y, count, 0, 0)); err != nil {
			return err
		}
		return void(mouse(input.DispatchMouseEventTypeMouseReleased, x, y, count, 0, 0))
	case "drag":
		tx, ty := num("tx"), num("ty")
		live.step(x, y, true)
		err := void(drag(x, y, tx, ty))
		live.point(tx, ty)
		return err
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
		if _, open := live.context(); !open {
			// Starting takes longer than one input may: it goes on by itself,
			// and the next looks show what came of it.
			go func() { _ = super.do(chromedp.Navigate(u)) }()
			return nil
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
			// Pages ask a move which buttons are down; it is a field of its own.
			if typ != input.DispatchMouseEventTypeMouseReleased {
				p["buttons"] = 1
			}
		}
		return chromedp.Void{}, t.Call(ctx, input.CommandDispatchMouseEvent, p, nil)
	}
}

// drag presses at one place, moves to another in steps, because a slider or a
// map follows the way and not only its end, and lets go there.
//
// Where the page makes a drag and drop of it (a card on a board, marked text),
// Chrome hands the rest to the operating system, and there is none behind a
// headless window that would bring it to an end. So it is intercepted and
// carried on from here.
func drag(x, y, tx, ty float64) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, t *chromedp.Target) (_ chromedp.Void, err error) {
		hearing, deaf := context.WithCancel(ctx)
		defer deaf()
		began := make(chan *input.DragData, 1)
		if err := chromedp.Listen(hearing, func(ev any) {
			if e, ok := ev.(*input.EventDragIntercepted); ok {
				select {
				case began <- e.Data:
				default:
				}
			}
		}); err != nil {
			return chromedp.Void{}, err
		}
		intercept := func(on bool) error {
			_, err := cdp.Call(ctx, t, input.SetInterceptDrags, input.SetInterceptDragsParams{Enabled: on})
			return err
		}
		if err := intercept(true); err != nil {
			return chromedp.Void{}, err
		}
		defer func() { err = errors.Join(err, intercept(false)) }()

		do := func(typ input.DispatchMouseEventType, x, y float64, clicks int64) error {
			_, err := mouse(typ, x, y, clicks, 0, 0)(ctx, t)
			return err
		}
		var data *input.DragData
		carry := func(typ input.DispatchDragEventType, x, y float64) error {
			_, err := cdp.Call(ctx, t, input.DispatchDragEvent, input.DispatchDragEventParams{Type: typ, X: x, Y: y, Data: data})
			return err
		}
		if err := do(input.DispatchMouseEventTypeMouseMoved, x, y, 0); err != nil {
			return chromedp.Void{}, err
		}
		if err := do(input.DispatchMouseEventTypeMousePressed, x, y, 1); err != nil {
			return chromedp.Void{}, err
		}
		const steps = 8
		var failed error
		for i := 1; i <= steps && failed == nil; i++ {
			px, py := x+(tx-x)*float64(i)/steps, y+(ty-y)*float64(i)/steps
			if data != nil {
				failed = carry(input.DispatchDragEventTypeDragOver, px, py)
				continue
			}
			if failed = do(input.DispatchMouseEventTypeMouseMoved, px, py, 1); failed != nil {
				break
			}
			select {
			case data = <-began:
				failed = carry(input.DispatchDragEventTypeDragEnter, px, py)
			case <-time.After(15 * time.Millisecond):
			}
		}
		if data != nil && failed == nil {
			failed = errors.Join(carry(input.DispatchDragEventTypeDragOver, tx, ty), carry(input.DispatchDragEventTypeDrop, tx, ty))
		}
		// Released in any case: a button that stays down turns every later
		// move into a drag.
		return chromedp.Void{}, errors.Join(failed, do(input.DispatchMouseEventTypeMouseReleased, tx, ty, 1))
	}
}

// pointAt remembers where an action of the agent is about to land, for the
// pointer in the live view. Best effort and quick: an element that is not
// there yet leaves the pointer where it was, and the action itself waits for
// it as before.
//
// While somebody watches, the pointer travels there, on the page as well as in
// the view; without anybody it costs the agent no time.
func pointAt(css string, click bool) {
	r, err := look(context.Background(), callWithArgs[[]float64](`(s) => {
		const e = document.querySelector(s);
		if (!e) return [];
		let r = e.getBoundingClientRect();
		if (!r.width || !r.height) return [];
		// The action scrolls it into view as well; the place counts after that.
		if (r.top < 0 || r.left < 0 || r.bottom > innerHeight || r.right > innerWidth) {
			e.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
			r = e.getBoundingClientRect();
		}
		const mid = (a, b, max) => (Math.max(a, 0) + Math.min(b, max)) / 2;
		return [mid(r.left, r.right, innerWidth), mid(r.top, r.bottom, innerHeight)];
	}`, css))
	if err != nil || len(r) != 2 {
		return
	}
	to := point{r[0], r[1]}
	if live.watched() {
		from, known := live.pointer()
		if !known {
			s := super.aktuelleSicht()
			from = point{float64(s.Breite) / 2, float64(s.Hoehe) / 2}
		}
		for i := 1; i < glideSteps; i++ {
			// Slow at both ends, as a hand is.
			f := float64(i) / glideSteps
			f = f * f * (3 - 2*f)
			x, y := from.x+(to.x-from.x)*f, from.y+(to.y-from.y)*f
			if _, err := look(context.Background(), mouse(input.DispatchMouseEventTypeMouseMoved, x, y, 0, 0, 0)); err != nil {
				break
			}
			if i%4 == 0 {
				live.point(x, y)
			}
			time.Sleep(glideTime / glideSteps)
		}
	}
	live.step(to.x, to.y, click)
}

// fitting is the page at the size of a watcher's window.
type fitting struct {
	mu sync.Mutex
	// chosen: the agent has picked a size itself. A test at 390 pixels stays
	// one, whoever looks.
	chosen bool
	size   *Sicht
	end    *time.Timer
}

var fit fitting

// now is the size in effect because somebody watches, or nil.
func (f *fitting) now() *Sicht {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.size
}

// drop forgets the watcher's size: something else sets one, or the browser is
// a new one.
func (f *fitting) drop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.size = nil
}

// choose notes whether the agent has a size of its own, and returns what was
// the case before.
func (f *fitting) choose(own bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.chosen
	f.chosen, f.size = own, nil
	return was
}

func resize(s Sicht) chromedp.Action[chromedp.Void] {
	return func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
		_, err := chromedp.EmulateViewport(s.Breite, s.Hoehe, chromedp.EmulateScale(s.Skala))(ctx, t)
		return chromedp.Void{}, err
	}
}

// LiveFit draws the page at the size of the window it is watched in: width and
// height in CSS pixels, scale the device pixels per CSS pixel. It holds for
// fitFor and is asked for again with every look; after that the page has its
// usual size again. Where the agent has chosen a size itself, nothing happens.
func (System) LiveFit(ctx context.Context, width, height int, scale float64) error {
	if _, open := live.context(); !open {
		return nil
	}
	s := Sicht{Breite: int64(min(max(width, 320), 2560)), Hoehe: int64(min(max(height, 240), 2000)), Skala: min(max(scale, 1), 2)}
	fit.mu.Lock()
	defer fit.mu.Unlock()
	if fit.chosen {
		return nil
	}
	if fit.size == nil || *fit.size != s {
		if _, err := look(ctx, resize(s)); err != nil {
			return err
		}
		fit.size = &s
		super.setScale(s.Skala)
	}
	if fit.end != nil {
		fit.end.Stop()
	}
	fit.end = time.AfterFunc(fitFor, unfit)
	return nil
}

func unfit() {
	fit.mu.Lock()
	defer fit.mu.Unlock()
	if fit.size == nil || fit.chosen {
		return
	}
	if _, err := look(context.Background(), func(ctx context.Context, t *chromedp.Target) (cdp.Empty, error) {
		return cdp.Call(ctx, t, emulation.ClearDeviceMetricsOverride, cdp.Empty{})
	}); err != nil && !errors.Is(err, errNoBrowser) {
		fit.end = time.AfterFunc(fitFor, unfit)
		return
	}
	fit.size = nil
	super.setScale(1)
}
