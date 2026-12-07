package browser

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
)

// Emulation is what the page is told about the person in front of it, beyond
// the size of the screen: dark mode, reduced motion, higher contrast, a colour
// vision deficiency, a language and a time zone. Like the viewport, it belongs
// to the session: a scenario is walked once under one setting, and a finding
// names the setting it was made under.
type Emulation struct {
	// ColorScheme is "light", "dark" or empty (the page's default).
	ColorScheme string `json:"color_scheme,omitempty"`
	// ReducedMotion answers prefers-reduced-motion with "reduce".
	ReducedMotion bool `json:"reduced_motion,omitempty"`
	// Contrast is "more", "less" or empty.
	Contrast string `json:"contrast,omitempty"`
	// Vision is a simulated colour vision deficiency or blur, empty for none.
	Vision string `json:"vision,omitempty"`
	// Locale is a BCP 47 tag such as "de-DE": Intl, navigator.language and
	// the Accept-Language header follow it.
	Locale string `json:"locale,omitempty"`
	// Timezone is an IANA zone such as "Europe/Berlin".
	Timezone string `json:"timezone,omitempty"`
}

func (e Emulation) isZero() bool { return e == Emulation{} }

// emulationParams are the fields of the emulate action. Pointers, because
// "not given" keeps the current value and is not the same as "turn it off".
type emulationParams struct {
	Reset         bool    `json:"reset"`
	ColorScheme   *string `json:"color_scheme"`
	ReducedMotion *bool   `json:"reduced_motion"`
	Contrast      *string `json:"contrast"`
	Vision        *string `json:"vision"`
	Locale        *string `json:"locale"`
	Timezone      *string `json:"timezone"`
}

var (
	colorSchemes = []string{"light", "dark"}
	contrasts    = []string{"more", "less"}
	// The vision deficiencies Chrome can simulate.
	visions = []string{"blurredVision", "reducedContrast", "achromatopsia", "deuteranopia", "protanopia", "tritanopia"}

	localeRe   = regexp.MustCompile(`^[A-Za-z]{2,3}([-_][A-Za-z0-9]{2,8})*$`)
	timezoneRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+\-]*(/[A-Za-z0-9_+\-]+)*$`)
)

// mergeEmulation applies the given fields to the current emulation. A field
// that is not given keeps its value, an empty string turns it off, and reset
// starts from nothing.
func mergeEmulation(cur Emulation, p emulationParams) (Emulation, error) {
	e := cur
	if p.Reset {
		e = Emulation{}
	}
	oneOf := func(name string, v *string, allowed []string, dst *string) error {
		if v == nil {
			return nil
		}
		s := strings.TrimSpace(*v)
		if s == "" || s == "none" {
			*dst = ""
			return nil
		}
		for _, a := range allowed {
			if strings.EqualFold(s, a) {
				*dst = a
				return nil
			}
		}
		return fmt.Errorf("%s %q is unknown — known: %s", name, s, strings.Join(allowed, ", "))
	}
	if err := oneOf("color_scheme", p.ColorScheme, colorSchemes, &e.ColorScheme); err != nil {
		return Emulation{}, err
	}
	if err := oneOf("contrast", p.Contrast, contrasts, &e.Contrast); err != nil {
		return Emulation{}, err
	}
	if err := oneOf("vision", p.Vision, visions, &e.Vision); err != nil {
		return Emulation{}, err
	}
	if p.ReducedMotion != nil {
		e.ReducedMotion = *p.ReducedMotion
	}
	if p.Locale != nil {
		s := strings.TrimSpace(*p.Locale)
		if s != "" && !localeRe.MatchString(s) {
			return Emulation{}, fmt.Errorf("locale %q is not a language tag such as de-DE", s)
		}
		e.Locale = strings.ReplaceAll(s, "_", "-")
	}
	if p.Timezone != nil {
		s := strings.TrimSpace(*p.Timezone)
		if s != "" && !timezoneRe.MatchString(s) {
			return Emulation{}, fmt.Errorf("timezone %q is not an IANA zone such as Europe/Berlin", s)
		}
		e.Timezone = s
	}
	return e, nil
}

// chromeVersionRe finds the version in the browser's own user agent; the
// headless one says "HeadlessChrome/131.0.0.0", which the pattern covers too.
var chromeVersionRe = regexp.MustCompile(`Chrome/([0-9][0-9.]*)`)

// userAgentFor is the user agent the page sees in a window size. A desktop
// keeps the browser's own. A mobile window gets the one of an Android phone
// or, from 600 px on the short side, of an Android tablet: sites decide on the
// user agent and on Client Hints as much as on the width, and a phone that
// announces itself as desktop Chrome gets the desktop page.
func userAgentFor(base string, s Sicht) (string, *emulation.UserAgentMetadata) {
	if !s.Mobil || base == "" {
		return base, nil
	}
	version := "131.0.0.0"
	if m := chromeVersionRe.FindStringSubmatch(base); m != nil {
		version = m[1]
	}
	major := strings.SplitN(version, ".", 2)[0]
	model, mobileToken, factor := "Pixel 8", " Mobile", "Mobile"
	if min(s.Breite, s.Hoehe) >= 600 {
		model, mobileToken, factor = "Pixel Tablet", "", "Tablet"
	}
	ua := fmt.Sprintf("Mozilla/5.0 (Linux; Android 14; %s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s%s Safari/537.36",
		model, version, mobileToken)
	meta := &emulation.UserAgentMetadata{
		Brands: []*emulation.UserAgentBrandVersion{
			{Brand: "Chromium", Version: major},
			{Brand: "Not_A Brand", Version: "24"},
		},
		Platform:        "Android",
		PlatformVersion: "14.0.0",
		Model:           model,
		Mobile:          mobileToken != "",
		FormFactors:     []string{factor},
	}
	return ua, meta
}

// acceptLanguage turns "de-DE" into "de-DE,de;q=0.9", the form a browser
// sends. Without a locale it is the browser's own list: an empty value would
// keep the language of the last override instead of going back.
func acceptLanguage(locale, base string) string {
	if locale == "" {
		return base
	}
	lang := strings.SplitN(locale, "-", 2)[0]
	if lang == locale {
		return locale
	}
	return locale + "," + lang + ";q=0.9"
}

// applyAction brings the tab to a window size and an emulation in one go. It
// runs inside run/do, that is with m.mu held, and reads m.baseUA directly.
//
// Everything is set every time, also what did not change: an override that is
// not repeated would otherwise survive a reset, and the order matters (the
// user agent follows the window size).
func (m *manager) applyAction(s Sicht, e Emulation) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		scale := s.Skala
		if scale <= 0 {
			scale = 1
		}
		opts := []chromedp.EmulateViewportOption{chromedp.EmulateScale(scale)}
		if s.Hoehe >= s.Breite {
			opts = append(opts, chromedp.EmulatePortrait)
		} else {
			opts = append(opts, chromedp.EmulateLandscape)
		}
		// Mobile mode is what makes Chrome honour <meta name="viewport"> and
		// answer (pointer: coarse); touch is what makes the page see a
		// touch screen. Without both, a 390 px window is a narrow desktop.
		if s.Mobil {
			opts = append(opts, chromedp.EmulateMobile, chromedp.EmulateTouch)
		}
		if _, err := chromedp.EmulateViewport(s.Breite, s.Hoehe, opts...)(ctx, t); err != nil {
			return fmt.Errorf("window size: %w", err)
		}

		if m.baseUA != "" {
			ua, meta := userAgentFor(m.baseUA, s)
			if _, err := cdp.Call(ctx, t, emulation.SetUserAgentOverride, emulation.SetUserAgentOverrideParams{
				UserAgent:         ua,
				AcceptLanguage:    acceptLanguage(e.Locale, m.baseLang),
				UserAgentMetadata: meta,
			}); err != nil {
				return fmt.Errorf("user agent: %w", err)
			}
		}

		// Chrome refuses a second locale override while one is in effect, so
		// the old one is lifted first. Lifting one that is not there is no
		// error worth reporting.
		_, _ = cdp.Call(ctx, t, emulation.SetLocaleOverride, emulation.SetLocaleOverrideParams{})
		if e.Locale != "" {
			icu := strings.ReplaceAll(e.Locale, "-", "_")
			if _, err := cdp.Call(ctx, t, emulation.SetLocaleOverride, emulation.SetLocaleOverrideParams{Locale: icu}); err != nil {
				return fmt.Errorf("locale %q: %w", e.Locale, err)
			}
		}
		_, _ = cdp.Call(ctx, t, emulation.SetTimezoneOverride, emulation.SetTimezoneOverrideParams{})
		if e.Timezone != "" {
			if _, err := cdp.Call(ctx, t, emulation.SetTimezoneOverride, emulation.SetTimezoneOverrideParams{TimezoneID: e.Timezone}); err != nil {
				return fmt.Errorf("timezone %q: %w", e.Timezone, err)
			}
		}

		// Each call replaces the whole set of emulated features, so only the
		// ones that are on are named; an empty set lifts them all. (A feature
		// named with an empty value is not lifted, it keeps the old value.)
		var features []*emulation.MediaFeature
		if e.ColorScheme != "" {
			features = append(features, &emulation.MediaFeature{Name: "prefers-color-scheme", Value: e.ColorScheme})
		}
		if e.ReducedMotion {
			features = append(features, &emulation.MediaFeature{Name: "prefers-reduced-motion", Value: "reduce"})
		}
		if e.Contrast != "" {
			features = append(features, &emulation.MediaFeature{Name: "prefers-contrast", Value: e.Contrast})
		}
		if _, err := cdp.Call(ctx, t, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: features}); err != nil {
			return fmt.Errorf("media features: %w", err)
		}

		vision := emulation.SetEmulatedVisionDeficiencyType("none")
		if e.Vision != "" {
			vision = emulation.SetEmulatedVisionDeficiencyType(e.Vision)
		}
		if _, err := cdp.Call(ctx, t, emulation.SetEmulatedVisionDeficiency, emulation.SetEmulatedVisionDeficiencyParams{Type: vision}); err != nil {
			return fmt.Errorf("vision %q: %w", e.Vision, err)
		}
		return nil
	})
}

// setzeEmulation sets the emulation for the session, keeping the window size.
func (m *manager) setzeEmulation(e Emulation) error {
	if err := m.do(m.applyAction(m.aktuelleSicht(), e)); err != nil {
		return err
	}
	m.mu.Lock()
	m.emu = e
	m.mu.Unlock()
	return nil
}

// aktuelleEmulation is the emulation the page currently runs under.
func (m *manager) aktuelleEmulation() Emulation {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.emu
}
