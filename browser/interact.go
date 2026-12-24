package browser

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"sort"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// scroll moves the page or a scrollable element and says where it ended up.
// With a selector and no distance it brings the element into view; with a
// selector and a distance it scrolls inside that element (a list, a dialog);
// without a selector it scrolls the page — by the distance, to an edge, or by
// most of a screen.
func scroll(selector string, by int64, edge string) (map[string]any, error) {
	edge = strings.ToLower(strings.TrimSpace(edge))
	if edge != "" && edge != "top" && edge != "bottom" {
		return nil, fmt.Errorf("edge %q is unknown — top or bottom", edge)
	}
	sel := ""
	if s := strings.TrimSpace(selector); s != "" {
		eff, err := resolveSelector(s)
		if err != nil {
			return nil, err
		}
		sel = eff
	}
	js := `function (sel, by, edge) {
  const root = document.scrollingElement || document.documentElement;
  let box = null;
  if (sel) {
    box = document.querySelector(sel);
    if (!box) return {error: 'element not found'};
    if (!by && !edge) box.scrollIntoView({block: 'center', inline: 'nearest'});
  }
  const target = (box && (by || edge)) ? box : null;
  if (target) {
    if (edge) target.scrollTop = edge === 'top' ? 0 : target.scrollHeight;
    else target.scrollBy(0, by);
    return {element: true, scroll_y: Math.round(target.scrollTop),
      height: Math.round(target.scrollHeight), visible_height: Math.round(target.clientHeight),
      at_end: target.scrollTop + target.clientHeight >= target.scrollHeight - 2};
  }
  if (!box) {
    if (edge) window.scrollTo(0, edge === 'top' ? 0 : root.scrollHeight);
    else window.scrollBy(0, by || Math.round(window.innerHeight * 0.8));
  }
  return {scroll_y: Math.round(window.scrollY), height: Math.round(root.scrollHeight),
    visible_height: Math.round(window.innerHeight),
    at_end: window.scrollY + window.innerHeight >= root.scrollHeight - 2};
}`
	out, err := run(super, callWithArgs[map[string]any](js, sel, by, edge))
	if err != nil {
		return nil, err
	}
	if msg, ok := out["error"].(string); ok {
		return nil, fmt.Errorf("%s", msg)
	}
	return out, nil
}

// keyNames are the keys press understands by name. A single printable
// character is understood as itself.
var keyNames = map[string]string{
	"enter": kb.Enter, "return": kb.Enter,
	"tab":    kb.Tab,
	"escape": kb.Escape, "esc": kb.Escape,
	"backspace": kb.Backspace,
	"delete":    kb.Delete,
	"space":     " ",
	"arrowup":   kb.ArrowUp, "up": kb.ArrowUp,
	"arrowdown": kb.ArrowDown, "down": kb.ArrowDown,
	"arrowleft": kb.ArrowLeft, "left": kb.ArrowLeft,
	"arrowright": kb.ArrowRight, "right": kb.ArrowRight,
	"home":     kb.Home,
	"end":      kb.End,
	"pageup":   kb.PageUp,
	"pagedown": kb.PageDown,
}

var modifierNames = map[string]chromedp.Modifier{
	"shift": chromedp.ModifierShift,
	"ctrl":  chromedp.ModifierCtrl, "control": chromedp.ModifierCtrl,
	"alt":  chromedp.ModifierAlt,
	"meta": chromedp.ModifierMeta, "cmd": chromedp.ModifierMeta,
}

// parseKey turns "Enter", "Shift+Tab" or "Ctrl+a" into the key and its
// modifiers.
func parseKey(spec string) (string, []chromedp.Modifier, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", nil, fmt.Errorf("key missing")
	}
	if spec == "+" {
		return "+", nil, nil
	}
	parts := strings.Split(spec, "+")
	// A combination ending in the plus key itself: "Shift++".
	if strings.HasSuffix(spec, "++") {
		parts = append(strings.Split(strings.TrimSuffix(spec, "++"), "+"), "+")
	}
	var mods []chromedp.Modifier
	for _, p := range parts[:len(parts)-1] {
		m, ok := modifierNames[strings.ToLower(strings.TrimSpace(p))]
		if !ok {
			return "", nil, fmt.Errorf("modifier %q is unknown — shift, ctrl, alt, meta", p)
		}
		mods = append(mods, m)
	}
	last := parts[len(parts)-1]
	if k, ok := keyNames[strings.ToLower(strings.TrimSpace(last))]; ok {
		return k, mods, nil
	}
	if r := []rune(last); len(r) == 1 {
		return last, mods, nil
	}
	names := make([]string, 0, len(keyNames))
	for k := range keyNames {
		names = append(names, k)
	}
	sort.Strings(names)
	return "", nil, fmt.Errorf("key %q is unknown — a single character or one of: %s", last, strings.Join(names, ", "))
}

// press sends a key, to the focused element or, with a selector, to that
// element after focusing it.
func press(selector, spec string) error {
	key, mods, err := parseKey(spec)
	if err != nil {
		return err
	}
	if s := strings.TrimSpace(selector); s != "" {
		eff, err := resolveSelector(s)
		if err != nil {
			return err
		}
		pointAt(eff, false)
		if err := super.do(chromedp.Focus(chromedp.CSS(eff), chromedp.NodeVisible)); err != nil {
			return err
		}
	}
	return super.do(chromedp.KeyEvent(key, chromedp.KeyModifiers(mods...)))
}

// hover moves the mouse onto an element: menus, tooltips and buttons that only
// appear on hover are otherwise out of reach.
func hover(selector string) error {
	eff, err := resolveSelector(strings.TrimSpace(selector))
	if err != nil {
		return err
	}
	pointAt(eff, false)
	js := `function (sel) {
  const el = document.querySelector(sel);
  if (!el) return null;
  el.scrollIntoView({block: 'center', inline: 'center'});
  const r = el.getBoundingClientRect();
  return [r.left + r.width / 2, r.top + r.height / 2];
}`
	xy, err := run(super, callWithArgs[[]float64](js, eff))
	if err != nil {
		return err
	}
	if len(xy) != 2 {
		return fmt.Errorf("element not found")
	}
	live.point(xy[0], xy[1])
	return super.do(chromedp.MouseEvent(input.DispatchMouseEventTypeMouseMoved, xy[0], xy[1]))
}

// choose picks an option of a native <select> by its value or its visible
// label and fires input and change, as a person choosing would. A drop-down
// built from divs is opened and chosen with click instead.
func choose(selector, option string) (map[string]any, error) {
	eff, err := resolveSelector(strings.TrimSpace(selector))
	if err != nil {
		return nil, err
	}
	js := `function (sel, want) {
  const el = document.querySelector(sel);
  if (!el) return {error: 'element not found'};
  if (el.tagName !== 'SELECT') return {error: 'not a <select> but <' + el.tagName.toLowerCase() + '> — open it with click and click the option'};
  const opts = Array.from(el.options);
  const label = o => (o.label || o.textContent || '').trim();
  const hit = opts.find(o => o.value === want) || opts.find(o => label(o) === want)
    || opts.find(o => label(o).toLowerCase().includes(want.toLowerCase()));
  if (!hit) return {error: 'no option ' + JSON.stringify(want), options: opts.slice(0, 40).map(label)};
  if (hit.disabled) return {error: 'option ' + JSON.stringify(label(hit)) + ' is disabled'};
  el.value = hit.value;
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
  return {value: hit.value, label: label(hit)};
}`
	pointAt(eff, true)
	out, err := run(super, callWithArgs[map[string]any](js, eff, option))
	if err != nil {
		return nil, err
	}
	if msg, ok := out["error"].(string); ok {
		if opts, ok := out["options"]; ok {
			return nil, fmt.Errorf("%s — options: %v", msg, opts)
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return out, nil
}

// shot is a captured picture and what the capture learned about the page.
type shot struct {
	data []byte
	// zoom is how far a mobile browser zoomed the page out to fit it on the
	// screen; below 1 the page is wider than the screen.
	zoom float64
	// contentWidth is the width of the page's content in CSS pixels.
	contentWidth float64
}

// capture takes a PNG of the visible area or of the whole page.
//
// By default in screen points, the size the screen has for the person in
// front of it: a phone renders at three device pixels per point, and a
// picture of 1170×2532 shows the eye nothing that one of 390×844 does not — it
// only costs nine times the pixels, and every one of them is read. hires
// keeps the device pixels, for the one picture where a detail matters.
//
// A mobile browser zooms a page out that is wider than its screen. The
// picture follows that zoom, so it shows what the phone shows, and the zoom is
// handed back: it is a finding of its own.
func capture(full, hires bool, dpr float64) chromedp.Action[shot] {
	return func(ctx context.Context, t *chromedp.Target) (shot, error) {
		if dpr <= 0 {
			dpr = 1
		}
		m, err := cdp.Call(ctx, t, page.GetLayoutMetrics, cdp.Empty{})
		if err != nil {
			return shot{}, err
		}
		zoom := 1.0
		if m.CSSVisualViewport != nil && m.CSSVisualViewport.Scale > 0 {
			zoom = m.CSSVisualViewport.Scale
		}
		// Output pixels = clip size × clip scale × device pixel ratio.
		scale := zoom
		if !hires {
			scale = zoom / dpr
		}
		p := page.CaptureScreenshotParams{Format: page.CaptureScreenshotFormatPng, FromSurface: ptrTo(true)}
		switch {
		case full && m.CSSContentSize != nil:
			p.CaptureBeyondViewport = ptrTo(true)
			p.Clip = &page.Viewport{Width: m.CSSContentSize.Width, Height: m.CSSContentSize.Height, Scale: scale}
		case m.CSSVisualViewport != nil:
			v := m.CSSVisualViewport
			p.Clip = &page.Viewport{X: v.PageX, Y: v.PageY, Width: v.ClientWidth, Height: v.ClientHeight, Scale: scale}
		}
		r, err := cdp.Call(ctx, t, page.CaptureScreenshot, p)
		if err != nil {
			return shot{}, err
		}
		out := shot{data: r.Data, zoom: zoom}
		if m.CSSContentSize != nil {
			out.contentWidth = m.CSSContentSize.Width
		}
		return out, nil
	}
}

// imageSize reads the size from a PNG header, so a screenshot result can say
// how large the picture is that the agent is about to read.
func imageSize(buf []byte) string {
	cfg, err := png.DecodeConfig(bytes.NewReader(buf))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%dx%d", cfg.Width, cfg.Height)
}

func ptrTo[T any](v T) *T { return &v }
