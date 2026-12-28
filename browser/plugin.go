package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
	"sort"
)

// System binds the headless Chrome to the target registry. No webhook, no
// credentials — the browser lives locally in the sandbox.
type System struct{}

func init() {
	target.Register(target.Descriptor{
		Env: []string{
			"COVEY_BROWSER_CHROME_PATH",
			"COVEY_BROWSER_HEADFUL",
			"COVEY_BROWSER_TIMEOUT_SECS",
		},
		Name:          "browser",
		Label:         "Browser (headless Chrome)",
		Description:   "A full headless Chrome as the universal adapter for web applications without a plugin of their own: open pages (navigate), read visible text/DOM (content), write screenshots into the sandbox (screenshot), click, type, scroll, press keys, hover and choose from a <select>; change the window size (viewport: phones, tablets upright and on their side, laptop to ultrawide, or your own numbers — phones and tablets as real mobile devices with touch and a mobile user agent) and what the page is told about its user (emulate: dark mode, reduced motion, contrast, colour vision deficiency, language, time zone); read the console errors and failed requests the page produced (console). That is what makes a web application testable across devices. Runs locally in the daemon (chromedp/DevTools protocol), needs no secrets. Which pages are reachable is gated by the egress allowlist.",
		Kind:          "builtin",
		Category:      target.CategoryWeb,
		Scopes:        []string{"navigate", "content", "screenshot", "click", "type", "viewport", "scroll", "press", "hover", "select", "emulate", "console"},
		System:        System{},
		NoCredentials: true,
		SetupDoc: `1. Activate the plugin here — no secrets are needed, everything runs locally
   in the sandbox (nothing on the control plane).

2. Enable it in the agent's ACCESS.md:
   - system: browser scope: navigate,content,screenshot,click,type,viewport,scroll,press,hover,select,emulate,console

3. Egress is decisive: the browser is the most powerful egress tool. Every
   host the agent may call must be on the org's egress allowlist — otherwise
   no page loads. Keep it narrow.

4. Guard-rails: every action is its own subject (browser:navigate,
   browser:click, …) and can be put under approval individually.

Note: the browser persists across a waking phase (cookies/login are kept) and
is terminated when the sandbox goes to sleep. It writes no cookies to disk;
covey keeps those of the sites an agent signed in to and gives them back. The sandbox image must contain
chromium (COVEY_BROWSER_CHROME_PATH overrides the path).`,
	})
}

func (System) Name() string { return "browser" }

// Kein target.Webhooker: der Browser nimmt keine externen Ereignisse an. Die
// Schnittstelle wird deshalb weggelassen und nicht mit ablehnenden Rueempfen
// erfuellt — wer sie implementiert, meldet damit eine Faehigkeit an, und die
// Einrichtung baut daraufhin einen Webhook-Schritt samt Adresse und
// Secret-Hinweis, den niemand befolgen kann.

// ActionSubject: every action gets its own guard-rail subject — navigate/click
// can thus be governed more strictly than plain reading.
func (System) ActionSubject(action string, _ json.RawMessage) string {
	return "browser:" + action
}

func (System) Execute(ctx context.Context, action string, params json.RawMessage, _ target.Credential) (any, error) {
	var in struct {
		URL       string `json:"url"`
		Selector  string `json:"selector"`
		Text      string `json:"text"`
		To        string `json:"to"`
		Full      bool   `json:"full"`
		Highlight string `json:"highlight"`
		Label     string `json:"label"`
		// Fenstergröße: entweder eine Voreinstellung (phone/tablet/desktop/wide)
		// oder Zahlen. Bei `viewport` gilt sie ab da für die Sitzung, bei
		// `screenshot` nur für dieses eine Bild.
		Preset string  `json:"preset"`
		Width  int64   `json:"width"`
		Height int64   `json:"height"`
		Scale  float64 `json:"scale"`
		Mobile *bool   `json:"mobile"`
		// screenshot: device pixels instead of CSS pixels.
		Hires bool `json:"hires"`
		// scroll: a distance in CSS pixels (negative = up) or an edge.
		By   int64  `json:"by"`
		Edge string `json:"edge"`
		// press: a key such as "Enter" or "Shift+Tab".
		Key string `json:"key"`
		// select: the value or the visible label of the option.
		Option string `json:"option"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &in); err != nil {
			return nil, fmt.Errorf("params: %w", err)
		}
	}

	switch action {
	case "viewport":
		sicht, err := leseSicht(in.Preset, in.Width, in.Height, in.Scale, in.Mobile, super.aktuelleSicht())
		if err != nil {
			return nil, err
		}
		if err := super.setzeSicht(sicht); err != nil {
			return nil, fmt.Errorf("viewport: %w", err)
		}
		return map[string]any{"viewport": sicht}, nil

	case "navigate":
		u, err := cleanURL(in.URL)
		if err != nil {
			return nil, err
		}
		before := super.log.count()
		page, err := run(super, func(ctx context.Context, t *chromedp.Target) (map[string]any, error) {
			if _, err := chromedp.Navigate(u)(ctx, t); err != nil {
				return nil, err
			}
			title, err := chromedp.Title()(ctx, t)
			if err != nil {
				return nil, err
			}
			loc, err := chromedp.Location()(ctx, t)
			if err != nil {
				return nil, err
			}
			return map[string]any{"url": loc, "title": title}, nil
		})
		if err != nil {
			return nil, fmt.Errorf("navigate %q: %w", u, err)
		}
		noteProblems(page, before)
		return page, nil

	case "content":
		var task chromedp.Action[string]
		if sel := strings.TrimSpace(in.Selector); sel != "" {
			eff, err := resolveSelector(sel)
			if err != nil {
				return nil, fmt.Errorf("content: %w", err)
			}
			pointAt(eff, false)
			task = chromedp.Text(chromedp.CSS(eff), chromedp.NodeVisible)
		} else {
			task = chromedp.Evaluate[string](`document.body ? document.body.innerText : ""`)
		}
		text, err := run(super, task)
		if err != nil {
			return nil, fmt.Errorf("content: %w", err)
		}
		out := map[string]any{"text": text}
		if len(text) > contentMax {
			out["text"] = text[:contentMax]
			out["truncated"] = true
			out["hint"] = fmt.Sprintf("content over %d characters — narrow it down with selector or use screenshot.", contentMax)
		}
		return out, nil

	case "screenshot":
		// Eine Größe nur für dieses Bild: ein Szenario wird einmal durchlaufen
		// und an mehreren Breiten festgehalten, ohne noch einmal zu navigieren.
		// Danach steht die Sitzung wieder, wo sie stand — sonst verschöbe ein
		// Beweisfoto stillschweigend alles, was danach kommt.
		if in.Preset != "" || in.Width > 0 || in.Height > 0 {
			sicht, err := leseSicht(in.Preset, in.Width, in.Height, in.Scale, in.Mobile, super.aktuelleSicht())
			if err != nil {
				return nil, err
			}
			// Back to the session's own size, not to that of somebody who
			// happens to watch; their next look asks for it again.
			own := fit.choose(true)
			vorher := super.aktuelleSicht()
			if err := super.setzeSicht(sicht); err != nil {
				return nil, fmt.Errorf("screenshot viewport: %w", err)
			}
			defer func() { _ = super.setzeSicht(vorher); fit.choose(own) }()
		}
		dest := in.To
		if dest == "" {
			dest = filepath.Join("browser", nextShotName())
		}
		local, err := localPath(ctx, dest)
		if err != nil {
			return nil, err
		}
		// Optional visual annotation: mark the highlight hit with a red frame (and
		// an optional label) before the screenshot is taken.
		if hl := strings.TrimSpace(in.Highlight); hl != "" {
			if err := annotate(hl, in.Label); err != nil {
				return nil, fmt.Errorf("highlight %q: %w", hl, err)
			}
		}
		sh, err := run(super, capture(in.Full, in.Hires, super.aktuelleSicht().Skala))
		buf := sh.data
		if err != nil {
			return nil, fmt.Errorf("screenshot: %w", err)
		}
		// Remove the annotation overlay again — the page stays operable.
		if strings.TrimSpace(in.Highlight) != "" {
			_ = super.do(chromedp.Evaluate[chromedp.Void](`(()=>{const o=document.getElementById('covey-annot');if(o)o.remove();})()`))
		}
		if err := os.MkdirAll(filepath.Dir(local), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(local, buf, 0o644); err != nil {
			return nil, err
		}
		// Additionally hand the screenshot to the recording (out-of-band as a
		// blob) — not into the result that goes back to the runtime.
		target.EmitArtifact(ctx, target.Artifact{MIME: "image/png", Bytes: buf})
		// Die Größe gehört ins Ergebnis: ein Beweisfoto ohne die Breite, bei
		// der es entstand, belegt „es ist kaputt" und nicht „es ist bei 390 px
		// kaputt" — und genau der Unterschied entscheidet, ob jemand den
		// Befund nachstellen kann.
		out := map[string]any{"path": local, "size": len(buf), "viewport": super.aktuelleSicht(),
			"hint": "the screenshot is local — read it directly to see the page."}
		if dim := imageSize(buf); dim != "" {
			out["image"] = dim
		}
		if e := super.aktuelleEmulation(); !e.isZero() {
			out["emulation"] = e
		}
		// A page wider than a phone's screen is shrunk to fit — text too small
		// to read, buttons too small to hit. That is a defect, and the picture
		// alone does not say so.
		if sh.zoom < 0.98 {
			out["zoomed_out"] = fmt.Sprintf("the page is wider than the screen: %.0f px of content on a %d px screen, shown at %.0f%% — something overflows horizontally",
				sh.contentWidth, super.aktuelleSicht().Breite, sh.zoom*100)
		}
		return out, nil

	case "click":
		sel := strings.TrimSpace(in.Selector)
		if sel == "" {
			return nil, fmt.Errorf("selector missing")
		}
		eff, err := resolveSelector(sel)
		if err != nil {
			return nil, fmt.Errorf("click %q: %w", sel, err)
		}
		before := super.log.count()
		pointAt(eff, true)
		if err := super.do(chromedp.Click(chromedp.CSS(eff), chromedp.NodeVisible)); err != nil {
			return nil, fmt.Errorf("click %q: %w", sel, err)
		}
		return noteProblems(map[string]any{"clicked": sel}, before), nil

	case "type":
		sel := strings.TrimSpace(in.Selector)
		if sel == "" {
			return nil, fmt.Errorf("selector missing")
		}
		eff, err := resolveSelector(sel)
		if err != nil {
			return nil, fmt.Errorf("type in %q: %w", sel, err)
		}
		pointAt(eff, true)
		if err := super.do(chromedp.SendKeys(chromedp.CSS(eff), in.Text, chromedp.NodeVisible)); err != nil {
			return nil, fmt.Errorf("type in %q: %w", sel, err)
		}
		return map[string]any{"typed": sel}, nil

	case "scroll":
		out, err := scroll(in.Selector, in.By, in.Edge)
		if err != nil {
			return nil, fmt.Errorf("scroll: %w", err)
		}
		return out, nil

	case "press":
		before := super.log.count()
		if err := press(in.Selector, in.Key); err != nil {
			return nil, fmt.Errorf("press %q: %w", in.Key, err)
		}
		return noteProblems(map[string]any{"pressed": in.Key}, before), nil

	case "hover":
		if strings.TrimSpace(in.Selector) == "" {
			return nil, fmt.Errorf("selector missing")
		}
		if err := hover(in.Selector); err != nil {
			return nil, fmt.Errorf("hover %q: %w", in.Selector, err)
		}
		return map[string]any{"hovered": in.Selector}, nil

	case "select":
		if strings.TrimSpace(in.Selector) == "" {
			return nil, fmt.Errorf("selector missing")
		}
		before := super.log.count()
		out, err := choose(in.Selector, in.Option)
		if err != nil {
			return nil, fmt.Errorf("select in %q: %w", in.Selector, err)
		}
		return noteProblems(out, before), nil

	case "emulate":
		var ep emulationParams
		if len(params) > 0 {
			if err := json.Unmarshal(params, &ep); err != nil {
				return nil, fmt.Errorf("params: %w", err)
			}
		}
		e, err := mergeEmulation(super.aktuelleEmulation(), ep)
		if err != nil {
			return nil, err
		}
		if err := super.setzeEmulation(e); err != nil {
			return nil, fmt.Errorf("emulate: %w", err)
		}
		return map[string]any{"emulation": e, "viewport": super.aktuelleSicht()}, nil

	case "console":
		items, dropped := super.log.drain()
		out := map[string]any{"problems": items, "count": len(items)}
		if items == nil {
			out["problems"] = []Problem{}
		}
		if dropped > 0 {
			out["dropped"] = dropped
			out["hint"] = fmt.Sprintf("%d older entries were dropped; only the last %d are kept between two console calls.", dropped, pageLogMax)
		}
		return out, nil

	default:
		return nil, fmt.Errorf("unknown action %q", strings.TrimSpace(action))
	}
}

// noteProblems adds to an action's result how many console errors and failed
// requests arrived while it ran, so the agent notices them without asking
// after every step. Events arrive asynchronously, so a late one shows up in
// the next action or in console.
func noteProblems(out map[string]any, before int) map[string]any {
	if n := super.log.count() - before; n > 0 {
		out["new_problems"] = n
		out["problems_hint"] = "the page reported errors — console lists them"
	}
	return out
}

// hitAttr marks the resolved :has-text hit in the DOM so that chromedp can
// afterwards grab it as a plain CSS selector.
const hitAttr = "data-covey-hit"

// hasTextRe recognizes the Playwright-style :has-text("…")/:has-text('…') —
// not valid CSS that querySelector would know.
var hasTextRe = regexp.MustCompile(`:has-text\(\s*(?:"([^"]*)"|'([^']*)')\s*\)`)

// parseHasText splits a selector containing :has-text("…") into its CSS prefix
// and the text being looked for. Without :has-text, ok=false. An empty prefix
// becomes "*" (any element).
func parseHasText(sel string) (css, needle string, ok bool) {
	m := hasTextRe.FindStringSubmatch(sel)
	if m == nil {
		return "", "", false
	}
	needle = m[1]
	if needle == "" {
		needle = m[2]
	}
	css = strings.TrimSpace(hasTextRe.ReplaceAllString(sel, ""))
	if css == "" {
		css = "*"
	}
	return css, needle, true
}

// resolveSelector translates Playwright-style :has-text("…") selectors, which
// plain CSS does not know, into a concrete CSS selector. The CSS prefix before
// :has-text is preserved (button.primary:has-text("Sign in") → only buttons
// with the visible text "Sign in"); what is matched is the *innermost* visible
// hit — as in Playwright. Plain CSS selectors pass through unchanged.
func resolveSelector(sel string) (string, error) {
	css, needle, ok := parseHasText(sel)
	if !ok {
		return sel, nil
	}
	// The selector and the text go in as ARGUMENTS of the function, not
	// spliced into its source: whatever they contain, they stay values.
	js := `function (css, needle, attr) {
  const hits = Array.from(document.querySelectorAll(css))
    .filter(e => (e.innerText || e.textContent || '').includes(needle));
  if (!hits.length) return 0;
  const vis = hits.filter(e => e.offsetParent !== null || e.getClientRects().length);
  const pool = vis.length ? vis : hits;
  const inner = pool.filter(e => !pool.some(o => o !== e && e.contains(o)));
  const el = inner[0] || pool[0];
  document.querySelectorAll('[' + attr + ']').forEach(x => x.removeAttribute(attr));
  el.setAttribute(attr, '1');
  return hits.length;
}`
	count, err := run(super, callWithArgs[int](js, css, needle, hitAttr))
	if err != nil {
		return "", fmt.Errorf("resolving :has-text: %w", err)
	}
	if count == 0 {
		return "", fmt.Errorf("no element with text %q found", needle)
	}
	return fmt.Sprintf("[%s=\"1\"]", hitAttr), nil
}

// callWithArgs calls a JavaScript function on the page with its arguments
// passed through the DevTools protocol as values — the alternative, splicing
// them into the source as JSON literals, is safe only as long as every splice
// point stays outside a string, which is a property of the template nobody
// checks when changing it. The function runs on the page's global object; a
// call without an object or context id is refused by the protocol.
func callWithArgs[T any](fn string, args ...any) chromedp.Action[T] {
	return func(ctx context.Context, t *chromedp.Target) (T, error) {
		global, err := chromedp.Evaluate[*runtime.RemoteObject]("globalThis")(ctx, t)
		if err != nil {
			var zero T
			return zero, err
		}
		return chromedp.CallFunctionOn[T](fn, func(p *runtime.CallFunctionOnParams) {
			p.ObjectID = global.ObjectID
		}, args...)(ctx, t)
	}
}

// annotate draws a red frame (and optionally a label) around the highlight hit
// before a screenshot — that is how the agent shows visually WHERE a defect
// sits. highlight is a CSS selector or :has-text("…"). The overlay sits over
// the page as #covey-annot and is removed again after the screenshot.
func annotate(highlight, label string) error {
	eff, err := resolveSelector(highlight)
	if err != nil {
		return err
	}
	js := `function (sel, text) {
  const el = document.querySelector(sel);
  if (!el) return false;
  el.scrollIntoView({block:'center',inline:'center'});
  const r = el.getBoundingClientRect();
  const old = document.getElementById('covey-annot'); if (old) old.remove();
  const c = document.createElement('div');
  c.id = 'covey-annot';
  c.style.cssText = 'position:fixed;inset:0;z-index:2147483647;pointer-events:none';
  const box = document.createElement('div');
  box.style.cssText = 'position:absolute;border:3px solid #e5484d;border-radius:4px;box-shadow:0 0 0 3px rgba(229,72,77,.35);left:'+(r.left-3)+'px;top:'+(r.top-3)+'px;width:'+(r.width+6)+'px;height:'+(r.height+6)+'px';
  c.appendChild(box);
  if (text) {
    const lab = document.createElement('div');
    lab.textContent = text;
    let top = r.top - 26; if (top < 2) top = r.bottom + 6;
    lab.style.cssText = 'position:absolute;left:'+Math.max(2,r.left-3)+'px;top:'+top+'px;background:#e5484d;color:#fff;font:600 13px/1.4 system-ui,sans-serif;padding:2px 8px;border-radius:4px;white-space:nowrap;max-width:90vw;overflow:hidden;text-overflow:ellipsis';
    c.appendChild(lab);
  }
  document.body.appendChild(c);
  return true;
}`
	ok, err := run(super, callWithArgs[bool](js, eff, label))
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("element not found")
	}
	return nil
}

// cleanURL enforces an http/https scheme — file:// and friends would abuse the
// browser for local file access and are rejected.
func cleanURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("url missing")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("url %q is invalid", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("only http/https allowed (not %q)", u.Scheme)
	}
	return u.String(), nil
}

// localPath resolves a sandbox path safely against the working directory — no
// escape via ".." or an absolute path outside it.
func localPath(ctx context.Context, p string) (string, error) {
	workdir := target.Workdir(ctx)
	if workdir == "" {
		return "", fmt.Errorf("no sandbox (no working directory in the context)")
	}
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("local path missing")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(workdir, p)
	}
	resolved := filepath.Clean(p)
	if resolved != workdir && !strings.HasPrefix(resolved, workdir+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q lies outside the sandbox working directory", p)
	}
	return resolved, nil
}

func (System) PromptDoc() string {
	return `Available browser actions (a headless Chrome you operate like a user; the session persists
   across several actions — cookies/login are kept):
   navigate {"url":"https://…"} opens a page and returns the title + final URL,
   content {"selector":"CSS selector (optional, empty = the whole page)"} returns the visible text (up to 20k characters),
   screenshot {"to":"local/path (optional)","full":true,"highlight":"CSS selector|:has-text(…) (optional)","label":"text (optional)"}
   writes a PNG into your sandbox (default: browser/shot-N.png) and returns the path — then read the file
   to see the page; full=true takes the whole scrollable page instead of just the visible area; highlight
   frames the matched element in red (with an optional label as a caption) — that is how you mark visually WHERE a
   defect sits. The picture is in CSS pixels (a phone is 390 px wide, not 1170); "hires":true keeps the device
   pixels for the one picture where a detail matters — it costs up to nine times as much to read,
   click {"selector":"CSS selector"} clicks the element,
   type {"selector":"CSS selector","text":"…"} types text into a field (never a password: that is what login is for),
   fill_person {} fills the form that is open in with the details of the person you work for (name, address, phone,
     e-mail, birth date), once they agreed to it; it says which fields it filled and sends nothing,
   login {} signs you in on the sign-in page that is open, with the login stored for this site, which you do not see;
   call it also when you know of none, the answer then says how the person gives you one,
   sign_up {} opens an account with the registration form that is open, where the task needs one: fill in everything
     else first, then call it. A password is made up, filled in and kept for you, and the form is sent; you do not see it.
     An empty field for the name gets your own address. If the form is refused, correct it and call it again,
   pay {"amount":"23.90","currency":"EUR","purpose":"what is bought","button":"CSS selector of the button that pays"} pays
   by card on the checkout page that is open, within what you may spend: the card is filled in for you and the button
   pressed; you do not see the card. Fill in everything else first, and name the total the page shows; add
   "postal_code" (of the billing address) where you know it, some card forms ask for it,
   scroll {"by":600} scrolls the page (negative = up; without anything: most of a screen down), {"edge":"top|bottom"}
   jumps to an end, {"selector":"…"} brings an element into view, {"selector":"…","by":400} scrolls INSIDE a
   scrollable element (a list, a dialog); the result says the position and whether the end is reached,
   press {"key":"Enter|Tab|Escape|ArrowDown|…|Shift+Tab|Ctrl+a","selector":"(optional: focus this first)"} presses a key,
   hover {"selector":"…"} moves the mouse onto an element (menus and tooltips that only open on hover),
   select {"selector":"select#country","option":"value or visible label"} chooses in a native <select> (a drop-down
   built from divs: click it open and click the option),
   viewport {"preset":"phone-small|phone|phone-landscape|tablet|tablet-landscape|laptop|desktop|wide|ultrawide"}
   or {"width":390,"height":844,"mobile":true,"scale":3} changes the window size and keeps it for the session — that
   is how you test responsive behaviour: walk the scenario once per size instead of reporting everything at one.
   Phones and tablets are real mobile devices: touch, a mobile user agent, and <meta name="viewport"> is honoured.
   screenshot takes the same parameters for a SINGLE picture (afterwards the session stands where it stood), and every
   screenshot result names the size it was taken at: a finding without its size cannot be reproduced,
   emulate {"color_scheme":"dark|light","reduced_motion":true,"contrast":"more|less","vision":"deuteranopia|protanopia|
   tritanopia|achromatopsia|blurredVision|reducedContrast","locale":"de-DE","timezone":"Europe/Berlin"} changes what the
   page is told about its user, for the rest of the session; a field you leave out stays, "" turns it off,
   {"reset":true} clears all. Screenshots name the emulation they were taken under,
   console {} lists what the page reported since the last call and forgets it: console errors and warnings,
   uncaught exceptions, failed requests and responses with an error status. navigate, click, press and select say
   "new_problems" when such entries arrived while they ran — look at them: many defects show there first.
   Selectors: plain CSS plus the extension :has-text("…") — it matches the innermost visible
   hit whose text contains the string (e.g. button:has-text("Sign in"), a:has-text("Next")).
   Useful when a button has no stable id/class. Works in click, type, content, scroll, press, hover and select.
   How to work: navigate first, then orient yourself with content OR screenshot, then act deliberately. Check with
   content where text decides; take a screenshot where the look decides, not after every step. For
   visual pages (dashboards, canvas) screenshot + read. WAITING: a page does not
   wake you when it changes, so do not use the blocked status to wait for one. For a step that a person has to do
   (a login, a proof of not being a robot) blocked is right, with the correlation_key you were told.
   Reachability: pages only load when their host is on the egress allowlist — if a navigation
   fails, that is often the cause.`
}

// leseSicht baut aus den Angaben einer Aktion eine Fenstergröße: eine
// Voreinstellung, eigene Zahlen, oder beides (die Zahlen gewinnen).
//
// Was fehlt, bleibt, wie es war — wer nur die Breite ändert, will die Höhe
// behalten, und eine 0 an dieser Stelle wäre ein Fenster ohne Fläche.
func leseSicht(preset string, breite, hoehe int64, skala float64, mobil *bool, jetzt Sicht) (Sicht, error) {
	s := jetzt
	if p := strings.ToLower(strings.TrimSpace(preset)); p != "" {
		v, ok := sichten[p]
		if !ok {
			namen := make([]string, 0, len(sichten))
			for k := range sichten {
				namen = append(namen, k)
			}
			sort.Strings(namen)
			return Sicht{}, fmt.Errorf("unknown preset %q — known: %s", preset, strings.Join(namen, ", "))
		}
		s = v
	}
	if breite > 0 {
		s.Breite, s.Name = breite, ""
	}
	if hoehe > 0 {
		s.Hoehe, s.Name = hoehe, ""
	}
	if skala > 0 {
		s.Skala = skala
	}
	if mobil != nil {
		s.Mobil = *mobil
	}
	// Grenzen, damit ein Tippfehler nicht den Browser aufhält: unter 200 px
	// rendert kaum eine Seite noch etwas Lesbares, über 4000 px wird das Bild
	// größer als jeder Bildschirm, auf dem es angesehen wird.
	if s.Breite < 200 || s.Breite > 4000 || s.Hoehe < 200 || s.Hoehe > 4000 {
		return Sicht{}, fmt.Errorf("viewport %dx%d is outside 200..4000", s.Breite, s.Hoehe)
	}
	return s, nil
}
