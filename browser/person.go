package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

// Filling in a person's details, as the autofill of a browser does it. Like
// Login it is called by the daemon and is no action of this plugin: whose
// details they are and whether they may be used here is not the agent's to say.
//
// It fills in what can be seen and is empty, in one form, and sends nothing.

const personTimeout = 30 * time.Second

// personJS finds the fields for personal details and fills them in. Without
// values it only says which details the form wants.
//
// Only fields a person looking at the page would see count: a page that hides
// a field for the phone number behind a form for the name gets no phone number.
const personJS = `function (raw) {
  const {origin, values} = JSON.parse(raw);
  if (origin && location.origin !== origin) return {moved: true};
  const all = (root, out) => {
    for (const e of root.querySelectorAll('*')) {
      if (e.tagName === 'INPUT' || e.tagName === 'SELECT' || e.tagName === 'TEXTAREA') out.push(e);
      if (e.shadowRoot) all(e.shadowRoot, out);
    }
    return out;
  };
  const W = document.documentElement.scrollWidth, H = Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0);
  const seen = e => {
    if (e.disabled || e.readOnly || e.closest('[aria-hidden="true"]')) return false;
    const r = e.getBoundingClientRect();
    if (r.width < 12 || r.height < 8 || r.right + scrollX <= 0 || r.bottom + scrollY <= 0 || r.left + scrollX >= W || r.top + scrollY >= H) return false;
    for (let n = e; n; n = n.parentElement || (n.getRootNode() instanceof ShadowRoot ? n.getRootNode().host : null)) {
      const s = getComputedStyle(n);
      if (s.display === 'none' || s.visibility === 'hidden' || Number(s.opacity) < 0.1 || s.clipPath !== 'none' || /^rect\(0/.test(s.clip)) return false;
      const b = n.getBoundingClientRect();
      if (s.overflow !== 'visible' && (b.width < 4 || b.height < 4)) return false;
    }
    return true;
  };
  const AUTO = {
    'given-name': 'first_name', 'family-name': 'last_name', 'name': 'full_name', 'organization': 'company',
    'street-address': 'street', 'address-line1': 'street', 'postal-code': 'postal_code', 'address-level2': 'city',
    'country': 'country', 'country-name': 'country', 'tel': 'phone', 'tel-national': 'phone', 'email': 'email',
    'bday': 'birth_date', 'bday-day': 'bday_day', 'bday-month': 'bday_month', 'bday-year': 'bday_year',
  };
  // In this order: "street number" is a number of a house before it is a
  // street, and "company name" is no name of a person.
  const HINT = [
    [/(stra(ss|ß)e|street|\brue\b|calle|\bvia\b|straat|ulica|\brua\b)\s*(,|&|\/|\+|und|and|et|y|en|i|e)\s*(haus|house|huis|n)/, 'street'],
    [/house.?(no|num)|street.?num|haus.?n(r|um)|\bn[uú]mero\b|num[eé]ro de (rue|voie)|huisnummer|nr domu/, 'house'],
    [/company|organi[sz]ation|firma|unternehmen|empresa|soci[eé]t[eé]|entreprise|azienda|bedrijf/, 'company'],
    [/first.?name|given.?name|fore.?name|vorname|pr[eé]nom|\bnombre\b|voornaam|imi[eę]|primeiro nome/, 'first_name'],
    [/last.?name|family.?name|sur.?name|nachname|familienname|nom de famille|apellido|cognome|achternaam|nazwisko|sobrenome/, 'last_name'],
    [/e.?mail/, 'email'],
    [/phone|\btel(\b|efon|[eé]fono|efono)|mobil|handy|telefoon/, 'phone'],
    [/zip|post.?(al)?.?(code|leitzahl)|\bplz\b|code postal|c[oó]digo postal|\bcap\b|kod pocztowy/, 'postal_code'],
    [/\bcity\b|\btown\b|\bort\b|stadt|wohnort|\bville\b|ciudad|citt[aà]|woonplaats|miasto|cidade/, 'city'],
    [/birth|geburt|naissance|nacimiento|nascita|geboorte|urodzenia|nascimento/, 'birth_date'],
    [/country|\bland\b|\bpays\b|pa[ií]s\b|paese|kraj/, 'country'],
    [/street|address(?!.*(2|zusatz))|stra(ss|ß)e|anschrift|adresse(?!.*zusatz)|\brue\b|direcci[oó]n|indirizzo|\bstraat\b|ulica|endere[cç]o/, 'street'],
    [/full.?name|your name|^name$|\bname\b.*\bname\b|vor- und nachname|nom complet/, 'full_name'],
  ];
  const kind = e => {
    if (['password', 'hidden', 'checkbox', 'radio', 'submit', 'button', 'file', 'search', 'image', 'reset', 'range', 'color'].includes(e.type)) return null;
    const auto = (e.autocomplete || e.getAttribute('autocomplete') || '').toLowerCase().trim().split(/\s+/);
    const last = auto[auto.length - 1];
    if (AUTO[last]) return AUTO[last];
    if (/^(cc-|one-time|username|new-|current-|address-line[23]|address-level[134]|additional|honorific|nickname)/.test(last)) return null;
    const label = [...(e.labels || [])].map(l => l.textContent).join(' ');
    for (const h of [e.name + ' ' + e.id, e.getAttribute('aria-label') || '', label, e.placeholder || '']) {
      const t = h.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_\-\[\]:.*]+/g, ' ').toLowerCase().trim();
      if (!t) continue;
      if (/user.?name|benutzer|login|coupon|gutschein|search|suche|card|karte|iban|\bcvc\b|captcha/.test(t)) return null;
      for (const [re, k] of HINT) if (re.test(t)) return k;
    }
    return e.type === 'email' ? 'email' : e.type === 'tel' ? 'phone' : null;
  };
  const found = all(document, []).filter(seen).map(e => ({e, k: kind(e)})).filter(f => f.k);
  // One form: the one the most details belong to.
  const groups = new Map();
  for (const f of found) { const g = f.e.form || document; groups.set(g, [...(groups.get(g) || []), f]); }
  let best = [];
  for (const g of groups.values()) if (new Set(g.map(f => f.k)).size > new Set(best.map(f => f.k)).size) best = g;
  // "Name" beside "first name" is the last name.
  if (best.some(f => f.k === 'first_name') && !best.some(f => f.k === 'last_name')) for (const f of best) if (f.k === 'full_name') f.k = 'last_name';
  const kinds = new Set(best.map(f => f.k));
  const NEEDS = {full_name: ['first_name', 'last_name'], house: ['street'], bday_day: ['birth_date'], bday_month: ['birth_date'], bday_year: ['birth_date']};
  const wants = [...new Set([...kinds].flatMap(k => NEEDS[k] || [k]))];
  if (!values) return {wants, origin: location.origin};

  const v = {...values};
  if (v.first_name || v.last_name) v.full_name = [v.first_name, v.last_name].filter(Boolean).join(' ');
  if (v.street && kinds.has('house')) {
    const m = /^(.*\S)\s+(\d+\s*[a-zA-Z]?(?:\s*[-\/]\s*\d+\s*[a-zA-Z]?)?)$/.exec(v.street) || (/^(\d+\s*[a-zA-Z]?)\s+(\S.*)$/.exec(v.street) || []).map((x, i, a) => a[[0, 2, 1][i]]);
    if (m && m.length) { v.street = m[1]; v.house = m[2]; }
  }
  const b = /^(\d{4})-(\d\d)-(\d\d)$/.exec(v.birth_date || '');
  if (b) { v.bday_year = b[1]; v.bday_month = b[2]; v.bday_day = b[3]; }
  const filled = new Set(), left = new Set();
  const own = k => NEEDS[k] || [k];
  for (const {e, k} of best) {
    let x = v[k];
    if (!x) continue;
    if (e.tagName === 'SELECT') {
      const norm = s => s.trim().toLowerCase();
      const same = o => [norm(o.value), norm(o.textContent)].some(s => s === norm(x) || (/^\d+$/.test(x) && /^\d+$/.test(s) && Number(s) === Number(x)));
      let o = [...e.options].find(same);
      if (!o && k === 'country') {
        // The country by its code or in another language.
        const code = c => { for (const l of ['en', 'de', 'fr', 'es', 'it', 'nl', 'pl', 'pt', document.documentElement.lang || 'en']) try {
          if (norm(new Intl.DisplayNames([l], {type: 'region'}).of(c)) === norm(x)) return true; } catch {} return false; };
        o = [...e.options].find(o => /^[A-Z]{2}$/.test(o.value) && code(o.value));
      }
      if (!o) { left.add(k); continue; }
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set.call(e, o.value);
    } else {
      if (e.value && e.value !== x) { left.add(k); continue; } // somebody's, or the site's own
      if (k === 'birth_date' && e.type !== 'date') {
        const p = (e.placeholder || '').toLowerCase(), y = v.bday_year, m = v.bday_month, d = v.bday_day;
        if (/^(tt|dd|jj|gg)\W/.test(p)) x = [d, m, y].join(p.match(/\W/)[0]);
        else if (/^mm\W(dd|tt)/.test(p)) x = [m, d, y].join(p.match(/\W/)[0]);
        else if (!/^(yyyy|jjjj|aaaa)-/.test(p)) { left.add(k); continue; } // which way round nobody can know
      }
      if (e.maxLength > 0 && x.length > e.maxLength) { left.add(k); continue; }
      const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      e.focus();
      Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, x);
      e.dispatchEvent(new InputEvent('input', {bubbles: true, inputType: 'insertReplacementText'}));
    }
    e.dispatchEvent(new Event('change', {bubbles: true}));
    e.dispatchEvent(new Event('blur'));
    if (e.value) for (const f of own(k)) filled.add(f); else left.add(k);
  }
  const open = new Set([...left].flatMap(own));
  return {wants, filled: [...filled].filter(f => !open.has(f)), left: [...open]};
}`

type personForm struct {
	Wants  []string `json:"wants"`
	Filled []string `json:"filled"`
	Left   []string `json:"left"`
	Origin string   `json:"origin"`
	Moved  bool     `json:"moved"`
}

func personCall(origin string, values map[string]string) chromedp.Action[personForm] {
	raw, _ := json.Marshal(map[string]any{"origin": origin, "values": values})
	return callWithArgs[personForm](personJS, string(raw))
}

// FillPerson fills the form that is open in with the details lookup returns
// for its site and the details it wants. An error of lookup is returned as it
// is. The answer names fields, never what is in them.
func (System) FillPerson(ctx context.Context,
	lookup func(ctx context.Context, site string, fields []string) (map[string]string, error),
) (map[string]any, error) {
	super.mu.Lock()
	defer super.mu.Unlock()
	if super.browserCtx == nil || super.browserCtx.Err() != nil {
		return nil, errors.New("fill_person: open the page with the form first")
	}
	run, cancel := context.WithTimeout(super.browserCtx, personTimeout)
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()

	at, err := chromedp.Run(run, chromedp.Action[string](openPage))
	if err != nil {
		return nil, fmt.Errorf("fill_person: %w", err)
	}
	u, err := url.Parse(at)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("fill_person: only on an https page")
	}
	origin := "https://" + strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	form, err := chromedp.Run(run, personCall("", nil))
	if err != nil {
		return nil, fmt.Errorf("fill_person: %w", err)
	}
	if form.Origin != origin {
		return nil, errors.New("fill_person: the page has just moved on; look at it and try again")
	}
	if len(form.Wants) == 0 {
		return nil, errors.New("fill_person: no field for personal details on this page. Open the form first; " +
			"one inside a frame of another site cannot be filled in")
	}
	values, err := lookup(run, u.Host, form.Wants)
	if err != nil {
		return nil, err
	}
	if values == nil {
		values = map[string]string{}
	}
	done, err := chromedp.Run(run, personCall(origin, values))
	switch {
	case err != nil:
		return nil, fmt.Errorf("fill_person: %w", err)
	case done.Moved:
		return nil, errors.New("fill_person: the page moved to another site; nothing was filled in")
	}
	var missing []string
	for _, f := range form.Wants {
		if values[f] == "" {
			missing = append(missing, f)
		}
	}
	return map[string]any{
		"filled": done.Filled, "missing": missing, "not_filled": done.Left, "url": at,
		"next": "Look at the form before you go on: nothing was sent. missing are details the person did not give; not_filled are details they did " +
			"give, but whose field holds something already or wants them written another way: say so, and offer them your browser for it. " +
			"Do not ask for them in the chat.",
	}, nil
}
