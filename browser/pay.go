package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

// Paying by card without the agent's hand. Like Login it is called by the
// daemon and is no action of this plugin: the card comes from the control
// plane, is good for one purchase, and must not pass through anything the
// agent writes or reads.
//
// Unlike a sign-in form, a card form mostly stands in a frame of the payment
// service, often one frame for each field. So the fields are looked for in all
// frames of the page. That is no way round the site the card is for: what the
// card can be charged is held by whoever issued it.

const (
	payTimeout = 90 * time.Second
	// payStep is how long the site has after the button was pressed: long while
	// it shows that it works, by locking the form, and short where it does not.
	payStep, payIdle = 25 * time.Second, 10 * time.Second
)

// cardJS finds the fields for a card in one frame, fills them in and empties
// them. It runs in a world of its own there: the page sees the fields change
// and nothing of this function.
const cardJS = `function (raw) {
  const {op, values} = JSON.parse(raw);
  const all = (root, out) => {
    for (const e of root.querySelectorAll('*')) {
      if (e.tagName === 'INPUT' || e.tagName === 'SELECT') out.push(e);
      if (e.shadowRoot) all(e.shadowRoot, out);
    }
    return out;
  };
  const locked = e => e.disabled || e.readOnly || !!e.closest('[aria-hidden="true"]');
  const seen = e => {
    const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 8 && r.height > 4 && s.visibility !== 'hidden' && s.display !== 'none' && Number(s.opacity) > 0.05;
  };
  const shown = e => !locked(e) && seen(e);
  const auto = e => (e.autocomplete || '').toLowerCase();
  const hint = e => [e.name, e.id, e.placeholder, e.getAttribute('aria-label'), e.getAttribute('data-elements-stable-field-name'),
    ...[...(e.labels || [])].map(l => l.textContent)].join(' ').toLowerCase();
  const AUTO = {'cc-number': 'number', 'cc-exp': 'expiry', 'cc-exp-month': 'month', 'cc-exp-year': 'year', 'cc-csc': 'cvc', 'cc-name': 'holder', 'postal-code': 'zip'};
  const HINT = [
    [/card.?number|cardnumber|kartennummer|num(e|é)ro de (la )?carte|n(u|ú)mero de (la )?tarjeta|numero (della )?carta|kaartnummer|ccnumber|cc-?num/, 'number'],
    [/\bcvc\b|\bcvv2?\b|\bcvn\b|\bcsc\b|security.?code|sicherheitscode|pr(ü|ue)fnummer|pr(ü|ue)fziffer|cryptogramme|card.?code/, 'cvc'],
    [/exp\w*.{0,8}month|ablaufmonat|exp-?mm\b/, 'month'],
    [/exp\w*.{0,8}year|ablaufjahr|exp-?yy/, 'year'],
    [/\bexp|expiry|expiration|ablaufdatum|g(ü|ue)ltig bis|mm ?\/ ?[yj]{2}|date d.expiration|caducidad|scadenza|vervaldatum/, 'expiry'],
    [/name on card|card.?holder|cardholder|karteninhaber|name auf der karte|titulaire|titular|intestatario|cc-?name/, 'holder'],
    [/postal|\bzip|postcode|postleitzahl|\bplz\b|code postal|c(ó|o)digo postal|\bcap\b/, 'zip'],
  ];
  const kind = e => {
    for (const w of auto(e).split(/\s+/)) if (AUTO[w]) return AUTO[w];
    if (e.tagName === 'INPUT' && !['text', 'tel', 'number', 'password', ''].includes(e.type)) return null;
    const h = hint(e);
    for (const [re, k] of HINT) if (re.test(h)) return k;
    return null;
  };
  const set = (e, v) => {
    const p = e.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    e.focus();
    Object.getOwnPropertyDescriptor(p, 'value').set.call(e, v);
    e.dispatchEvent(new InputEvent('input', {bubbles: true, inputType: 'insertText'}));
    e.dispatchEvent(new Event('change', {bubbles: true}));
    e.dispatchEvent(new Event('blur', {bubbles: true}));
  };
  const digits = s => String(s).replace(/\D/g, '');
  const every = all(document, []);
  if (op === 'clear') {
    let left = 0;
    for (const e of every) {
      const d = digits(e.value), k = kind(e);
      if (d && (d === values.number || k === 'cvc' && d === values.cvc || k === 'expiry' && [values.year, values.year.slice(-2)].some(y => d === values.month + y))) {
        set(e, '');
        if (digits(e.value) === d) e.remove();
        left++;
      }
    }
    return {cleared: left};
  }
  const found = {};
  for (const e of every.filter(shown)) {
    const k = kind(e);
    // On the page itself the agent fills in an address; into a frame of the
    // payment service it does not reach.
    if (k === 'zip' && (window === window.top || op === 'look' && e.value)) continue;
    if (k) (found[k] = found[k] || []).push(e);
  }
  // Some forms offer expiry and code only once the number is complete. The
  // tiny fields some frames keep for the browser's own autofill are not those.
  if (found.number) for (const e of every) {
    const k = kind(e);
    if (['expiry', 'cvc'].includes(k) && !found[k] && !e.disabled && !e.readOnly && (seen(e) || !locked(e))) found[k] = [e];
  }
  const counts = {};
  for (const k in found) counts[k] = found[k].length;
  if (op === 'zip') for (const k in found) if (k !== 'zip') delete found[k];
  if (op === 'look') return {fields: counts, busy: every.some(e => locked(e) && seen(e) && ['number', 'cvc'].includes(kind(e)))};
  const done = [], bad = [];
  for (const k in found) {
    if (found[k].length > 1 && k === 'number') return {bad: ['number']};
    const e = found[k][0];
    if (k === 'holder' && e.value.trim()) continue;
    let want = values[k];
    if (k === 'zip') { if (want && !e.value) { set(e, want); done.push(k); } continue; }
    if (k === 'expiry') {
      const long = /[yj]{4}|a{4}/i.test(e.placeholder || '') || e.maxLength >= 7 && /[yj]{4}/i.test(hint(e));
      want = values.month + '/' + (long ? values.year : values.year.slice(-2));
    }
    if (e.tagName === 'SELECT') {
      const n = Number(want), o = [...e.options].find(o => [o.value, o.textContent].some(t => /^\s*\d+/.test(t) && (parseInt(t, 10) === n || k === 'year' && parseInt(t, 10) === n % 100)));
      if (!o) { bad.push(k); continue; }
      set(e, o.value);
      if (e.value !== o.value) { bad.push(k); continue; }
    } else {
      if (k === 'year' && e.maxLength === 2) want = want.slice(-2);
      set(e, want);
      const same = k === 'holder' ? e.value === want : digits(e.value) === digits(want);
      if (!same) { bad.push(k); continue; }
    }
    done.push(k);
  }
  return {done, bad};
}`

type cardLook struct {
	Fields map[string]int `json:"fields"`
	Done   []string       `json:"done"`
	Bad    []string       `json:"bad"`
	// Busy: a field for the card is there and locked, as while the shop works
	// on the payment.
	Busy bool `json:"busy"`
}

// frames are the frames of the page while a payment runs. The browser keeps
// those of another site in processes of their own, as targets beside the page;
// each is attached to once and let go in the end.
type frames struct {
	page  context.Context
	other map[target.ID]context.Context
	stop  []context.CancelFunc
}

func (f *frames) close() {
	for _, c := range f.stop {
		c()
	}
}

// roots are the page and the frames that stand beside it by now.
func (f *frames) roots(ctx context.Context) ([]context.Context, error) {
	all, err := chromedp.Targets(ctx)
	if err != nil {
		return nil, err
	}
	own := chromedp.FromContext(f.page).BrowserContextID
	out := []context.Context{f.page}
	for _, i := range all {
		if i.Type != "iframe" || i.BrowserContextID != own {
			continue
		}
		c, ok := f.other[i.TargetID]
		if !ok || c.Err() != nil {
			var stop context.CancelFunc
			c, stop = chromedp.NewContext(f.page, chromedp.WithTargetID(i.TargetID), chromedp.WithDetachOnCancel())
			// The first run attaches, and what it attaches ends with its own
			// context: so that is the frame's, not one with a time limit.
			undo := context.AfterFunc(ctx, stop)
			_, err := chromedp.Run(c, func(context.Context, *chromedp.Target) (chromedp.Void, error) { return chromedp.Void{}, nil })
			undo()
			if err != nil {
				stop()
				continue
			}
			f.other[i.TargetID] = c
			f.stop = append(f.stop, stop)
		}
		out = append(out, c)
	}
	return out, nil
}

// each calls cardJS in every frame and hands over each answer. Frames that go
// away meanwhile are left out.
func (f *frames) each(ctx context.Context, op string, values map[string]string, got func(cardLook)) error {
	raw, _ := json.Marshal(map[string]any{"op": op, "values": values})
	roots, err := f.roots(ctx)
	if err != nil {
		return err
	}
	for i, root := range roots {
		at, cancel := context.WithTimeout(root, liveTimeout)
		stop := context.AfterFunc(ctx, cancel)
		_, err := chromedp.Run(at, func(ctx context.Context, t *chromedp.Target) (chromedp.Void, error) {
			tree, err := cdp.Call(ctx, t, page.GetFrameTree, cdp.Empty{})
			if err != nil {
				return chromedp.Void{}, err
			}
			var walk func(n *page.FrameTree)
			walk = func(n *page.FrameTree) {
				if n == nil || n.Frame == nil || ctx.Err() != nil {
					return
				}
				w, err := cdp.Call(ctx, t, page.CreateIsolatedWorld, page.CreateIsolatedWorldParams{FrameID: n.Frame.ID, WorldName: "covey"})
				if err == nil {
					l, err := chromedp.CallFunctionOn[cardLook](cardJS, func(p *runtime.CallFunctionOnParams) {
						p.ExecutionContextID = w.ExecutionContextID
					}, string(raw))(ctx, t)
					if err == nil {
						got(l)
					}
				}
				for _, c := range n.ChildFrames {
					walk(c)
				}
			}
			walk(tree.FrameTree)
			return chromedp.Void{}, nil
		})
		stop()
		cancel()
		if i == 0 && err != nil {
			return err
		}
	}
	return ctx.Err()
}

// form counts the fields for a card on the whole page. busy: one stands
// there locked.
func (f *frames) form(ctx context.Context) (all map[string]int, busy bool, err error) {
	all = map[string]int{}
	err = f.each(ctx, "look", nil, func(l cardLook) {
		busy = busy || l.Busy
		for k, n := range l.Fields {
			all[k] += n
		}
	})
	return all, busy, err
}

func wholeCard(f map[string]int) bool {
	return f["number"] == 1 && f["cvc"] > 0 && (f["expiry"] > 0 || f["month"] > 0 && f["year"] > 0)
}

// Pay fills in the card form of the open page and presses button. lookup is
// asked for the card once both are found, with the site the browser is on; an
// error of it is returned as it is. sent says whether the button was pressed,
// also beside an error: from then on the purchase may have gone through.
//
// zip is the postal code of the bill, for a payment service that asks for it
// beside the card. Whether the payment went through stands on the page, which
// the agent reads next.
func (System) Pay(ctx context.Context, button, zip string,
	lookup func(ctx context.Context, site string) (map[string]string, error),
) (out map[string]any, sent bool, err error) {
	sel, err := resolveSelector(strings.TrimSpace(button))
	if err != nil {
		return nil, false, fmt.Errorf("pay: button: %w", err)
	}
	super.mu.Lock()
	defer super.mu.Unlock()
	if super.browserCtx == nil || super.browserCtx.Err() != nil {
		return nil, false, errors.New("pay: open the checkout first")
	}
	run, cancel := context.WithTimeout(super.browserCtx, payTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()

	in := &frames{page: super.browserCtx, other: map[target.ID]context.Context{}}
	defer in.close()

	u, err := payPage(run)
	if err != nil {
		return nil, false, err
	}
	var form map[string]int
	for end := time.Now().Add(5 * time.Second); ; {
		if form, _, err = in.form(run); err != nil {
			return nil, false, fmt.Errorf("pay: %w", err)
		}
		if wholeCard(form) || time.Now().After(end) {
			break
		}
		if err := nap(run, loginPoll); err != nil {
			return nil, false, err
		}
	}
	switch {
	case form["number"] > 1:
		return nil, false, errors.New("pay: there is more than one field for a card number on this page")
	case !wholeCard(form):
		return nil, false, errors.New("pay: no complete card form on this page. Choose payment by card first and go to the page " +
			"where number, expiry and security code are entered; other ways of paying are for a person")
	case form["zip"] > 0 && strings.TrimSpace(zip) == "":
		return nil, false, errors.New("pay: the card form also asks for the postal code of the billing address. Call pay again with it as \"postal_code\"")
	}
	const ready = `function (sel) { const l = document.querySelectorAll(sel); if (l.length !== 1) return l.length;
  const r = l[0].getBoundingClientRect(); return r.width > 0 && r.height > 0 ? 1 : 0; }`
	if n, err := chromedp.Run(run, callWithArgs[int](ready, sel)); err != nil || n != 1 {
		return nil, false, fmt.Errorf("pay: the button %q has to be exactly one visible element of the page, found %d", button, n)
	}
	card, err := lookup(run, u.Host)
	if err != nil {
		return nil, false, err
	}
	card = maps.Clone(card)
	card["zip"] = strings.TrimSpace(zip)
	// Nobody who watches sees the card either. Deferred first, so it ends last.
	defer freeze()()
	// Whatever happens from here on: no card stays on the page.
	defer func() {
		ctx, cancel := context.WithTimeout(super.browserCtx, liveTimeout)
		defer cancel()
		_ = in.each(ctx, "clear", card, func(cardLook) {})
	}()
	// The answer took its time. The card is for the site it was asked for.
	if now, err := payPage(run); err != nil || now.Host != u.Host {
		return nil, false, errors.New("pay: the page moved to another site; nothing was filled in")
	}
	var filled, bad []string
	if err := in.each(run, "fill", card, func(l cardLook) { filled, bad = append(filled, l.Done...), append(bad, l.Bad...) }); err != nil {
		return nil, false, fmt.Errorf("pay: %w", err)
	}
	got := map[string]int{}
	for _, k := range filled {
		got[k]++
	}
	if len(bad) == 0 && !wholeCard(got) {
		bad = []string{"not all of its fields"}
	}
	if len(bad) > 0 {
		return nil, false, fmt.Errorf("pay: the form did not take the card (%s); nothing was sent", strings.Join(bad, ", "))
	}
	if err := nap(run, 2*loginPoll); err != nil {
		return nil, false, err
	}
	// Some ask for the postal code only once they know the card.
	if late, _, err := in.form(run); err == nil && late["zip"] > 0 {
		if card["zip"] == "" {
			return nil, false, errors.New("pay: the card form asks for the postal code of the billing address; nothing was sent. " +
				"Call pay again with it as \"postal_code\"")
		}
		_ = in.each(run, "zip", card, func(l cardLook) { filled = append(filled, l.Done...) })
	}
	if _, err := chromedp.Run(run, chromedp.Evaluate[bool](`!!document.activeElement && (document.activeElement.blur(), true)`)); err != nil {
		return nil, false, fmt.Errorf("pay: %w", err)
	}
	if err := settled(run, sel); err != nil {
		return nil, false, fmt.Errorf("pay: the button %q %w; nothing was sent", button, err)
	}
	// Pressed is said before it is: whether a click that ended in an error
	// arrived is not known, and then the purchase counts.
	press, stop := context.WithTimeout(run, 15*time.Second)
	defer stop()
	sent = true
	if _, err := chromedp.Run(press, chromedp.Click(chromedp.CSS(sel), chromedp.NodeVisible)); err != nil {
		return nil, sent, fmt.Errorf("pay: pressing the button: %w", err)
	}
	// A shop locks the form while it works, and may only then read the card: a
	// locked one is neither gone nor refused. One that was locked and opens
	// again was refused. The number alone says nothing: some forms fold it away
	// as soon as it is complete.
	gone, back, locked := 0, 0, false
	for at := time.Now(); time.Since(at) < payStep && (locked || time.Since(at) < payIdle) && gone < 3 && back < 3; {
		if nap(run, loginPoll) != nil {
			break
		}
		f, busy, err := in.form(run)
		there := f["number"] > 0 || f["cvc"] > 0
		if err == nil && !busy && !there {
			gone++
		} else {
			gone = 0
		}
		if err == nil && !busy && there && locked {
			back++
		} else {
			back = 0
		}
		locked = locked || busy
	}
	out = map[string]any{"filled": filled, "next": "The card was sent and the form is gone. Look at the page: whether the order went through stands there."}
	if gone < 3 {
		out["next"] = "The button was pressed. The form is still there, as some shops leave it: look at the page whether the order went through. If the bank wants the payment confirmed, " +
			"ask a person to your browser. If the card was refused, say so rather than paying again."
	}
	if at, err := chromedp.Run(run, chromedp.Action[string](openPage)); err == nil {
		out["url"] = at
	}
	if title, err := chromedp.Run(run, chromedp.Title()); err == nil {
		out["title"] = title
	}
	return out, sent, nil
}

// settled waits until the button has stopped moving and nothing lies over it. A
// form that has just been filled in grows and shrinks, and a click that misses
// would count as a payment.
func settled(ctx context.Context, sel string) error {
	const where = `function (sel) { const b = document.querySelector(sel); if (!b) return '';
  let r = b.getBoundingClientRect();
  if (r.top < 0 || r.bottom > innerHeight) { b.scrollIntoView({block: 'center', behavior: 'instant'}); r = b.getBoundingClientRect(); }
  const at = b.getRootNode().elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
  return at && (b.contains(at) || at.contains(b)) && !b.disabled ? [r.x, r.y, r.width, r.height].map(Math.round).join() : ''; }`
	last, same := "", 0
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		at, err := chromedp.Run(ctx, callWithArgs[string](where, sel))
		if err != nil {
			return err
		}
		if at != "" && at == last {
			if same++; same == 3 {
				return nil
			}
		} else {
			same = 0
		}
		last = at
		if err := nap(ctx, loginPoll); err != nil {
			return err
		}
	}
	return errors.New("cannot be pressed: it is locked, covered or keeps moving")
}

// payPage is the address of the checkout.
func payPage(ctx context.Context) (*url.URL, error) {
	at, err := chromedp.Run(ctx, chromedp.Action[string](openPage))
	if err != nil {
		return nil, fmt.Errorf("pay: %w", err)
	}
	u, err := url.Parse(at)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("pay: only on an https page")
	}
	return u, nil
}

func nap(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
