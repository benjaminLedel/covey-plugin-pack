// Package browser binds a full headless Chrome as a target-system plugin: the
// agent navigates, reads page content, takes screenshots, clicks and types —
// the universal adapter for web applications that have no target-system
// plugin of their own. Driven by a real Chromium over the DevTools protocol
// (chromedp, pure Go). "Headless" only means "without a visible window" — the
// same engine, full rendering; the "seeing" is done by the screenshot.
//
// Everything runs locally in the sandbox daemon (Descriptor.NoCredentials, as
// with the dev plugin); the browser needs no secrets. Which pages it can reach
// is still gated by the org's egress allowlist — the browser is the most
// powerful egress tool, which is why ACCESS.md, activation and guard-rails
// (subject browser:<action>) apply as with any target system.
package browser

import (
	"context"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// shotCounter hands out consecutive default screenshot names per process.
var shotCounter atomic.Int64

func nextShotName() string {
	return fmt.Sprintf("shot-%d.png", shotCounter.Add(1))
}

// contentMax caps how much page text content returns straight into the
// session — larger pages belong in a screenshot or behind a narrow selector.
const contentMax = 20000

// actionTimeout caps a single browser action (navigation, click, …).
// Overridable via COVEY_BROWSER_TIMEOUT_SECS.
func actionTimeout() time.Duration {
	if s, err := strconv.Atoi(strings.TrimSpace(os.Getenv("COVEY_BROWSER_TIMEOUT_SECS"))); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	return 45 * time.Second
}

// manager keeps one persistent Chromium alive across the agent's waking phase
// (cookies/tabs/login survive between actions) and serializes all runs — a
// chromedp context cannot be driven concurrently, and Covey works serially per
// agent anyway.
type manager struct {
	mu            sync.Mutex
	allocCancel   context.CancelFunc
	browserCtx    context.Context
	browserCancel context.CancelFunc
	// relay forwards Chromium's traffic to an egress proxy that wants
	// credentials (#92); nil where the environment names no such proxy. It
	// lives as long as the browser does.
	relay *relay
	// sicht ist die Fenstergröße, in der gerade gerendert wird. Sie gehört an
	// die Sitzung und nicht an die einzelne Aktion: ein Szenario wird einmal
	// durchlaufen, und was dabei gefunden wird, gilt für diese Breite.
	sicht Sicht
	// emu is the rest of what the page is told about its user (dark mode,
	// language, …); like sicht it belongs to the session.
	emu Emulation
	// baseUA is the browser's own user agent, read once per start before any
	// override, so a mobile window can say "Android" and a desktop one can go
	// back to what it was.
	baseUA string
	// baseLang is the browser's own language list ("en-US,en"), to go back
	// to when a locale emulation ends.
	baseLang string
	// scale is the device pixel ratio in effect (float bits), readable without
	// mu for the live view (live.go).
	scale atomic.Uint64
	// sessions is asked for what is kept when a browser starts (session.go).
	sessions func(ctx context.Context) (map[string][]byte, error)
	// log collects console errors and failed requests until the agent asks.
	log pageLog
}

// Sicht ist eine Fenstergröße samt der Angaben, die aus einem schmalen Fenster
// erst ein Telefon machen. Ohne mobile/scale rendert eine Seite in 390 px
// Breite immer noch als Schreibtisch: das responsive Verhalten hängt an
// Media-Queries UND an den Geräteangaben.
type Sicht struct {
	Breite int64   `json:"width"`
	Hoehe  int64   `json:"height"`
	Skala  float64 `json:"scale,omitempty"`
	Mobil  bool    `json:"mobile,omitempty"`
	// Name ist die Voreinstellung, aus der die Zahlen stammen (phone, tablet,
	// desktop, wide) — leer, wenn jemand eigene Zahlen gesetzt hat. Er steht im
	// Ergebnis eines Screenshots, damit ein Befund die Breite mitbringt, bei
	// der er entstanden ist.
	Name string `json:"preset,omitempty"`
}

// Voreinstellungen: benannte Größen, damit zwei Läufe desselben Szenarios
// vergleichbar sind. Rohe Zahlen sind daneben erlaubt — aber ein Bericht, in
// dem „phone" steht, sagt mehr als einer mit 390.
//
// They span the aspect ratios a page meets: the narrowest phone still sold
// (320 px), a current phone upright and on its side, a tablet both ways, a
// small laptop, a desktop, a full-HD and an ultrawide screen.
var sichten = map[string]Sicht{
	"phone-small":      {Breite: 320, Hoehe: 568, Skala: 2, Mobil: true, Name: "phone-small"},
	"phone":            {Breite: 390, Hoehe: 844, Skala: 3, Mobil: true, Name: "phone"},
	"phone-landscape":  {Breite: 844, Hoehe: 390, Skala: 3, Mobil: true, Name: "phone-landscape"},
	"tablet":           {Breite: 820, Hoehe: 1180, Skala: 2, Mobil: true, Name: "tablet"},
	"tablet-landscape": {Breite: 1180, Hoehe: 820, Skala: 2, Mobil: true, Name: "tablet-landscape"},
	"laptop":           {Breite: 1366, Hoehe: 768, Name: "laptop"},
	"desktop":          {Breite: 1440, Hoehe: 900, Name: "desktop"},
	"wide":             {Breite: 1920, Hoehe: 1080, Name: "wide"},
	"ultrawide":        {Breite: 2560, Hoehe: 1080, Name: "ultrawide"},
}

// standardSicht ist die Größe, in der ohne Zutun gerendert wird — dieselbe, die
// hier fest verdrahtet stand.
func standardSicht() Sicht { return sichten["desktop"] }

var super = &manager{}

// extraOptions are for tests: a site with a certificate of its own.
var extraOptions []chromedp.ExecAllocatorOption

func init() { target.OnShutdown(super.shutdown) }

// ensureLocked starts the browser on demand (the lock must be held) and
// returns the browser context that actions run against.
func (m *manager) ensureLocked() (context.Context, error) {
	if m.browserCtx != nil && m.browserCtx.Err() == nil {
		return m.browserCtx, nil
	}
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	// The container IS the sandbox — Chromium's own setuid sandbox needs kernel
	// caps that are missing here, so --no-sandbox is defensible. Small /dev/shm
	// in containers → --disable-dev-shm-usage.
	//
	// Die Fenstergröße kommt aus der Sitzung. Fest verdrahtet stand hier
	// 1440x900, und damit war jeder Befund eines QA-Agenten stillschweigend
	// „bei 1440x900" — responsives Verhalten überhaupt nicht prüfbar, und ein
	// Screenshot am Ticket sagte die Breite nicht dazu.
	if m.sicht.Breite == 0 {
		m.sicht = standardSicht()
	}
	opts = append(opts,
		chromedp.NoSandbox,
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.WindowSize(int(m.sicht.Breite), int(m.sicht.Hoehe)),
	)
	opts = append(opts, extraOptions...)
	if os.Getenv("COVEY_BROWSER_HEADFUL") != "" {
		// Visible mode (needs an X server/Xvfb) — for the later live-view/takeover
		// stage. The default stays headless.
		opts = append(opts, chromedp.Flag("headless", false))
	}
	if p := strings.TrimSpace(os.Getenv("COVEY_BROWSER_CHROME_PATH")); p != "" {
		opts = append(opts, chromedp.ExecPath(p))
	}
	// An egress proxy with credentials in the URL is one Chromium cannot use
	// itself (#92) — it goes through the relay instead.
	if up, noProxy := envProxy(); needsRelay(up) {
		if m.relay == nil {
			r, err := startRelay(up)
			if err != nil {
				return nil, fmt.Errorf("browser: start the proxy relay: %w", err)
			}
			m.relay = r
		}
		opts = append(opts, chromedp.ProxyServer(m.relay.Addr()))
		if bl := bypassList(noProxy); bl != "" {
			opts = append(opts, chromedp.Flag("proxy-bypass-list", bl))
		}
	}
	// A cold start is attempted twice before it counts as broken.
	//
	// chromedp talks to the browser it starts through a pipe since v0.17, so the
	// websocket-URL timeout that used to fail here (#11) no longer applies; the
	// retry stays for the cold start that hangs in other ways. A start that needs
	// more than a whole action is not slow, it is stuck — a lock in the profile
	// directory, a process that came up without announcing its port — and the
	// thing that reliably fixed it was starting again, which is what a human
	// re-running the pipeline was doing by hand.
	//
	// Twice, not more: the second attempt separates the transient from the
	// broken. Where Chromium is missing or unusable, both fail in about the same
	// way and the error names the last one, so nothing is hidden — only the coin
	// flip is.
	var fehler error
	for versuch := 1; versuch <= 2; versuch++ {
		// Detached from any single action: the session is the whole point of
		// this plugin — cookies and login are meant to survive across several
		// actions. It is ended via allocCancel/browserCancel (Close), not via an
		// inherited context.
		allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
		rootCtx, rootCancel := chromedp.NewContext(allocCtx)
		// An empty run forces the browser to start and binds the initial tab to
		// the long-lived browserCtx — NOT to a timeout child, whose cancel()
		// would tear the tab down again right away. A missing Chromium surfaces
		// here as a clear error (instead of only on the first navigation).
		//
		// The tab is in a browser context of its own, which keeps its cookies and
		// its storage in memory. Those of the profile the browser starts with
		// stand in a directory that a shell in the same sandbox can read.
		err := chromedp.Do(rootCtx)
		var browserCtx context.Context
		var browserCancel context.CancelFunc
		if err == nil {
			browserCtx, browserCancel = chromedp.NewContext(rootCtx, chromedp.WithNewBrowserContext())
			if err = chromedp.Do(browserCtx); err != nil {
				browserCancel()
			}
		}
		if err != nil {
			rootCancel()
			allocCancel()
			fehler = err
			continue
		}
		m.allocCancel, m.browserCtx = allocCancel, browserCtx
		m.browserCancel = func() { browserCancel(); rootCancel() }
		m.setScale(m.sicht.Skala)
		live.open(browserCtx)
		fit.drop()
		m.restoreLocked()
		m.afterStartLocked()
		return m.browserCtx, nil
	}
	return nil, fmt.Errorf("chromium start failed twice (is chromium installed in the sandbox image?): %w", fehler)
}

// afterStartLocked prepares a browser that has just started (mu is held): it
// reads the browser's own user agent, starts collecting console and network
// problems, and — after a restart in the middle of a session — puts the window
// size and the emulation back, which a new browser does not know.
//
// None of it is fatal. A browser that cannot do these things can still
// navigate and click; the agent then gets the desktop user agent and no
// problem list, and the error of the next emulating action says why.
func (m *manager) afterStartLocked() {
	ctx, cancel := context.WithTimeout(m.browserCtx, actionTimeout())
	defer cancel()
	if ua, err := chromedp.Run(ctx, chromedp.Evaluate[string]("navigator.userAgent")); err == nil {
		m.baseUA = ua
	}
	if langs, err := chromedp.Run(ctx, chromedp.Evaluate[string]("navigator.languages.join(',')")); err == nil {
		m.baseLang = langs
	}
	_ = m.log.watch(m.browserCtx)
	_, _ = chromedp.Run(ctx, stayInTab)
	if (m.sicht != Sicht{} && m.sicht != standardSicht()) || !m.emu.isZero() {
		s := m.sicht
		if s.Breite == 0 {
			s = standardSicht()
		}
		_, _ = chromedp.Run(ctx, m.applyAction(s, m.emu))
	}
}

// run runs one chromedp action serialized and returns its value. A function
// and not a method, because a method cannot take a type parameter.
func run[T any](m *manager, a chromedp.Action[T]) (T, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	bctx, err := m.ensureLocked()
	if err != nil {
		var zero T
		return zero, err
	}
	runCtx, cancel := context.WithTimeout(bctx, actionTimeout())
	defer cancel()
	return chromedp.Run(runCtx, a)
}

// do runs a series of chromedp actions atomically and serialized.
func (m *manager) do(steps ...chromedp.Action[chromedp.Void]) error {
	_, err := run(m, chromedp.Steps(steps...))
	return err
}

// shutdown terminates the browser when the sandbox shuts down — otherwise the
// Chromium process would outlive the waking phase.
func (m *manager) shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.browserCancel != nil {
		m.browserCancel()
	}
	if m.allocCancel != nil {
		m.allocCancel()
	}
	m.browserCtx, m.browserCancel, m.allocCancel = nil, nil, nil
	live.open(nil)
	if m.relay != nil {
		m.relay.Close()
		m.relay = nil
	}
}

// setzeSicht stellt die Fenstergröße um und merkt sie sich für die Sitzung.
//
// Über die Emulation und nicht über das Fenster: die Fenstergröße wird beim
// Start gesetzt und lässt sich danach nicht mehr ändern, die Emulation schon —
// und sie ist zugleich das, was ein Telefon von einem schmalen Schreibtisch
// unterscheidet (Gerätepixel, mobiler Modus).
func (m *manager) setzeSicht(s Sicht) error {
	if s.Skala <= 0 {
		s.Skala = 1
	}
	fit.choose(true)
	if err := m.do(m.applyAction(s, m.aktuelleEmulation())); err != nil {
		return err
	}
	m.mu.Lock()
	m.sicht = s
	m.mu.Unlock()
	m.setScale(s.Skala)
	return nil
}

// stayInTab keeps what a page opens in the one tab there is (#128). A link or a
// form with a target of its own would open a second one, which no action
// reaches and no live view shows.
var stayInTab = chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
	_, err := cdp.Call(ctx, t, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: `(() => {
  const here = n => {
    const t = (n.getAttribute('target') || document.querySelector('base[target]')?.getAttribute('target') || '').toLowerCase();
    if (t && !['_self', '_top', '_parent'].includes(t) && !document.getElementsByName(t).length) n.setAttribute('target', '_self');
  };
  addEventListener('click', e => {
    const a = e.composedPath().find(n => n instanceof Element && n.matches('a[href], area[href]'));
    if (a) here(a);
  }, true);
  addEventListener('submit', e => { if (e.target instanceof HTMLFormElement) here(e.target); }, true);
  window.open = u => { if (u) location.href = u; return window; };
})()`})
	return err
})

// aktuelleSicht ist die Größe, in der gerade gerendert wird.
func (m *manager) aktuelleSicht() Sicht {
	if s := fit.now(); s != nil {
		return *s
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sicht.Breite == 0 {
		return standardSicht()
	}
	return m.sicht
}

func (m *manager) setScale(s float64) {
	if s <= 0 {
		s = 1
	}
	m.scale.Store(math.Float64bits(s))
}

// liveScale is the device pixel ratio the page renders at.
func (m *manager) liveScale() float64 {
	if s := math.Float64frombits(m.scale.Load()); s > 0 {
		return s
	}
	return 1
}
