package browser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

const (
	testCard = "4242424242424242"
	testCVC  = "737"
)

// checkout is a shop with the kinds of card form there are. The frames come
// from a server of their own, as those of a payment service do.
func checkout(t *testing.T) string {
	t.Helper()
	serve := func(pages map[string]string) string {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if r.Method == http.MethodPost {
				ok := strings.ReplaceAll(r.PostFormValue("n"), " ", "") == testCard && r.PostFormValue("c") == testCVC
				_, _ = fmt.Fprintf(w, "<title>Order</title>card ok: %t, expires %s%s%s, for %s", ok, r.PostFormValue("e"), r.PostFormValue("m"), r.PostFormValue("y"), r.PostFormValue("h"))
				return
			}
			_, _ = fmt.Fprint(w, "<!doctype html><title>Checkout</title>"+pages[r.URL.Path])
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	psp := serve(map[string]string{
		"/n": `<input name=cardnumber autocomplete=cc-number oninput="parent.postMessage({n:value},'*')">`,
		"/e": `<input name=exp-date placeholder="MM / YY" oninput="parent.postMessage({e:value},'*')">`,
		"/c": `<input name=cvc oninput="parent.postMessage({c:value},'*')">`,
	})
	one := serve(map[string]string{"/": `<input id=n autocomplete=cc-number oninput="e.removeAttribute('aria-hidden'); c.style.display = ''"><input id=e placeholder="MM / YY" aria-hidden=true>
<input id=c autocomplete=cc-csc style="display:none"><input id=z name=postal placeholder=ZIP>
<script>onmessage = () => parent.postMessage([n, e, c, z].map(i => i.value).join(' '), '*')</script>`})
	one = strings.Replace(one, "127.0.0.1", "pay.example", 1)
	psp = strings.Replace(psp, "127.0.0.1", "pay.example", 1)
	return serve(map[string]string{
		"/plain": `<form method=post><input name=h autocomplete=cc-name value="Ada L"><input name=n autocomplete=cc-number>
<input name=e placeholder="MM/JJJJ" aria-label="Ablaufdatum"><input name=c aria-label="Sicherheitscode"><input name=search><button id=buy>Pay</button></form>`,
		"/selects": `<form method=post><input name=n placeholder="Card number"><input name=c autocomplete=cc-csc>
<select name=m autocomplete=cc-exp-month><option value="">Month<option value=11>11 - Nov<option value=12>12 - Dec</select>
<select name=y autocomplete=cc-exp-year><option value="">Year<option>2033<option>2034</select><button id=buy>Pay</button></form>`,
		// The shop never sees the number; its button asks the frames.
		"/frames": `<iframe src="` + psp + `/n"></iframe><iframe src="` + psp + `/e"></iframe><iframe src="` + psp + `/c"></iframe>
<button id=buy>Pay</button><p id=o></p><script>const g = {}; onmessage = e => Object.assign(g, e.data);
buy.onclick = () => { const s = JSON.stringify(g); setTimeout(() => { document.body.innerHTML = '<p id=o></p>'; o.textContent = 'got ' + s }, 100) }</script>`,
		// Locks its fields while it works and reads them only then.
		"/slow": `<input id=n autocomplete=cc-number><input id=e autocomplete=cc-exp><input id=c autocomplete=cc-csc><button id=buy>Pay</button>
<script>buy.onclick = () => { for (const i of [n, e, c]) i.disabled = true;
setTimeout(() => { document.body.innerText = 'got ' + n.value + ' ' + e.value + ' ' + c.value }, 3000) }</script>`,
		// Folds the number away once it is complete.
		"/folds": `<input id=n autocomplete=cc-number onchange="if (value) style.opacity = 0"><input id=e autocomplete=cc-exp><input id=c autocomplete=cc-csc>
<button id=buy>Pay</button><script>buy.onclick = () => setTimeout(() => { document.body.innerText = 'got ' + n.value + ' ' + e.value + ' ' + c.value }, 3000)</script>`,
		// The button moves for a while after the card was entered.
		"/moves": `<input id=n autocomplete=cc-number><input id=e autocomplete=cc-exp><input id=c autocomplete=cc-csc><div id=d></div><button id=buy>Pay</button>
<script>c.onchange = () => { let h = 0; const i = setInterval(() => { d.style.height = (h += 40) + 'px'; if (h > 900) clearInterval(i) }, 60) };
buy.onclick = () => { document.body.innerText = 'got ' + n.value }</script>`,
		"/covered": `<input autocomplete=cc-number><input autocomplete=cc-exp><input autocomplete=cc-csc><button id=buy onclick="o.textContent='pressed'">Pay</button><p id=o></p>
<div style="position:fixed;inset:0;background:#fff8"></div>`,
		"/declined": `<input id=n autocomplete=cc-number><input id=e autocomplete=cc-exp><input id=c autocomplete=cc-csc><button id=buy>Pay</button><p id=o></p>
<script>buy.onclick = () => { n.disabled = true; setTimeout(() => { n.disabled = false; o.textContent = 'declined ' + (n.value.length === 16) }, 1500) }</script>`,
		// One frame for all, which asks for the postal code too and shows the
		// rest of the card after the number.
		"/one": `<iframe src="` + one + `/"></iframe><input name=zip><button id=buy onclick="frames[0].postMessage(1, '*')">Pay</button>
<script>onmessage = e => { document.body.innerText = 'got ' + e.data }</script>`,
		"/refused": `<input autocomplete=cc-number><input autocomplete=cc-exp><input autocomplete=cc-csc><button id=buy onclick="o.textContent='declined'">Pay</button><p id=o></p>`,
		"/two":     `<input autocomplete=cc-number><input autocomplete=cc-number><input autocomplete=cc-exp><input autocomplete=cc-csc><button id=buy>Pay</button>`,
		"/stubborn": `<input autocomplete=cc-number oninput="value=''"><input autocomplete=cc-exp><input autocomplete=cc-csc>
<button id=buy onclick="document.title='pressed'">Pay</button>`,
		"/none": `<input name=q><button id=buy>Pay</button>`,
	})
}

func TestPay(t *testing.T) {
	t.Setenv("COVEY_BROWSER_CHROME_PATH", findChromium(t))
	extraOptions = []chromedp.ExecAllocatorOption{chromedp.Flag("ignore-certificate-errors", true),
		// Another site, not only another port: the browser keeps those apart.
		chromedp.Flag("host-resolver-rules", "MAP pay.example 127.0.0.1")}
	t.Cleanup(func() { super.shutdown(); extraOptions = nil })
	base := checkout(t)
	ctx := context.Background()
	asked, zip := 0, ""
	pay := func(path, button string, no error) (map[string]any, bool, error) {
		t.Helper()
		if _, err := exec2(t, ctx, "navigate", `{"url":"`+base+path+`"}`); err != nil {
			t.Fatal(err)
		}
		asked = 0
		return System{}.Pay(ctx, button, zip, func(_ context.Context, site string) (map[string]string, error) {
			if asked++; site != strings.TrimPrefix(base, "https://") {
				t.Errorf("asked for %s", site)
			}
			return map[string]string{"number": testCard, "month": "12", "year": "2034", "cvc": testCVC, "holder": "COVEY"}, no
		})
	}
	body := func() string {
		t.Helper()
		v, err := run(super, chromedp.Evaluate[string](`document.body.innerText + '|' + [...document.querySelectorAll('input')].map(e => e.value).join('|')`))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	for path, want := range map[string]string{
		"/plain":   "card ok: true, expires 12/2034, for Ada L",
		"/selects": "card ok: true, expires 122034",
		"/slow":    "got " + testCard + " 12/34 " + testCVC,
		"/moves":   "got " + testCard,
		"/folds":   "got " + testCard + " 12/34 " + testCVC,
		"/frames":  `got {"n":"` + testCard + `","e":"12/34","c":"` + testCVC + `"}`,
	} {
		out, sent, err := pay(path, `button:has-text("Pay")`, nil)
		if got := body(); err != nil || !sent || !strings.Contains(got, want) || !strings.Contains(out["next"].(string), "is gone") {
			t.Errorf("%s: %v, sent %t, %v; the page: %s", path, out, sent, err, got)
		}
	}

	// Whoever watches sees the page as it was before the card.
	if _, err := exec2(t, ctx, "navigate", `{"url":"`+base+`/declined"}`); err != nil {
		t.Fatal(err)
	}
	before, _, _, err := System{}.LiveFrame(ctx, 800)
	if err != nil {
		t.Fatal(err)
	}
	seen, watching := 0, make(chan struct{})
	filled := make(chan struct{})
	go func() {
		defer close(watching)
		for {
			frame, _, _, err := System{}.LiveFrame(ctx, 800)
			select {
			case <-filled:
				return
			default:
			}
			if seen++; err != nil || !bytes.Equal(frame, before) {
				t.Errorf("a picture of its own while paying, %v", err)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	_, _, err = System{}.Pay(ctx, "#buy", "", func(context.Context, string) (map[string]string, error) {
		return map[string]string{"number": testCard, "month": "12", "year": "2034", "cvc": testCVC}, nil
	})
	close(filled)
	<-watching
	if err != nil || seen < 10 {
		t.Errorf("watched %d times, %v", seen, err)
	}
	if after, _, _, err := (System{}).LiveFrame(ctx, 800); err != nil || bytes.Equal(after, before) {
		t.Errorf("no new picture after paying, %v", err)
	}

	// Pressed and still there: said so, and nothing of the card is left.
	out, sent, err := pay("/refused", "#buy", nil)
	if got := body(); err != nil || !sent || !strings.Contains(out["next"].(string), "still there") ||
		!strings.Contains(got, "declined") || strings.Contains(got, testCard) || strings.Contains(got, testCVC) {
		t.Errorf("refused: %v, sent %t, %v; the page: %s", out, sent, err, got)
	}

	start := time.Now()
	out, sent, err = pay("/declined", "#buy", nil)
	if got := body(); err != nil || !sent || !strings.Contains(out["next"].(string), "still there") || !strings.Contains(got, "declined true") ||
		strings.Contains(got, testCard) || strings.Contains(got, "12/34") || time.Since(start) > payStep {
		t.Errorf("declined: %v, sent %t, %v after %s; the page: %s", out, sent, err, time.Since(start), got)
	}

	if _, sent, err := pay("/covered", "#buy", nil); err == nil || sent || strings.Contains(body(), "pressed") || strings.Contains(body(), testCard) {
		t.Errorf("covered: sent %t, %v; the page: %s", sent, err, body())
	}
	// The postal code is missing: said before anybody is asked for a card.
	if _, sent, err := pay("/one", "#buy", nil); err == nil || !strings.Contains(err.Error(), "postal_code") || sent || asked != 0 {
		t.Errorf("without a postal code: sent %t, asked %d times, %v", sent, asked, err)
	}
	zip = "10115"
	if _, sent, err := pay("/one", "#buy", nil); err != nil || !sent || !strings.Contains(body(), "got "+testCard+" 12/34 "+testCVC+" 10115") {
		t.Errorf("one frame: sent %t, %v; the page: %s", sent, err, body())
	}
	zip = ""

	// Without a card form or button nobody is asked for a card.
	for path, button := range map[string]string{"/two": "#buy", "/none": "#buy", "/plain": "#other"} {
		if _, sent, err := pay(path, button, nil); err == nil || sent || asked != 0 {
			t.Errorf("%s %s: sent %t, asked %d times, %v", path, button, sent, asked, err)
		}
	}
	// A field that goes away while the card is made: not sent either.
	if _, err := exec2(t, ctx, "navigate", `{"url":"`+base+`/refused"}`); err != nil {
		t.Fatal(err)
	}
	_, sent, err = System{}.Pay(ctx, "#buy", "", func(ctx context.Context, _ string) (map[string]string, error) {
		_, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`document.querySelector('[autocomplete=cc-csc]').remove() || true`))
		return map[string]string{"number": testCard, "month": "12", "year": "2034", "cvc": testCVC}, err
	})
	if got := body(); err == nil || sent || strings.Contains(got, "declined") || strings.Contains(got, testCard) {
		t.Errorf("half a form: sent %t, %v; the page: %s", sent, err, got)
	}
	no := errors.New("not today")
	if _, sent, err := pay("/plain", "#buy", no); !errors.Is(err, no) || sent {
		t.Errorf("a refusal came back as %v, sent %t", err, sent)
	}
	// A form that does not take the number is not sent.
	if _, sent, err := pay("/stubborn", "#buy", nil); err == nil || sent || strings.Contains(err.Error(), testCard) {
		t.Errorf("stubborn: sent %t, %v", sent, err)
	}
	if title, _ := run(super, chromedp.Title()); title == "pressed" {
		t.Error("the button was pressed all the same")
	}
}
