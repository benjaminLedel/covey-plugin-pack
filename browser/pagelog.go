package browser

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// Problem is something the page reported that a person in front of it would
// not see, and a developer would want to: a console error, an exception
// nothing caught, a request that failed, a response with an error status.
// Many defects show here before they show on the screen.
type Problem struct {
	// Kind is "console", "exception", "request_failed" or "http_error".
	Kind string `json:"kind"`
	// Level is "error" or "warning" for console messages.
	Level  string `json:"level,omitempty"`
	Text   string `json:"text"`
	URL    string `json:"url,omitempty"`
	Status int64  `json:"status,omitempty"`
	// Where is the place in the page's code, "app.js:120:7".
	Where string `json:"where,omitempty"`
}

const (
	// pageLogMax bounds what one waking phase keeps: a page that logs in a
	// loop must not grow the daemon without end, and nobody reads the
	// two-hundred-and-first copy of the same error.
	pageLogMax = 200
	// problemTextMax cuts a single message; a stack in a message is noise in
	// a report.
	problemTextMax = 500
	// requestURLsMax bounds the request-id → URL map that names the URL of a
	// failed request (the failure event does not carry it).
	requestURLsMax = 2000
)

// pageLog collects the problems of the session until the agent reads them.
type pageLog struct {
	mu      sync.Mutex
	items   []Problem
	dropped int
	// total counts every problem ever added, so an action can say how many
	// arrived while it ran, also when older ones were read or dropped.
	total int
	urls  map[network.RequestID]string
}

func (l *pageLog) add(p Problem) {
	if len(p.Text) > problemTextMax {
		p.Text = p.Text[:problemTextMax] + "…"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total++
	if len(l.items) >= pageLogMax {
		l.items = l.items[1:]
		l.dropped++
	}
	l.items = append(l.items, p)
}

// drain hands out what was collected since the last drain and forgets it.
func (l *pageLog) drain() ([]Problem, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	items, dropped := l.items, l.dropped
	l.items, l.dropped = nil, 0
	return items, dropped
}

func (l *pageLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total
}

func (l *pageLog) rememberURL(id network.RequestID, u string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.urls == nil || len(l.urls) >= requestURLsMax {
		l.urls = map[network.RequestID]string{}
	}
	l.urls[id] = u
}

func (l *pageLog) urlOf(id network.RequestID) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.urls[id]
}

// watch subscribes to the console and the network of the tab. It is called
// once per browser start, with the browser's own context, and ends with it.
func (l *pageLog) watch(ctx context.Context) error {
	// Console subscribes when it returns, so nothing between here and the
	// first range is lost.
	messages := chromedp.Console(ctx)
	go func() {
		for msg, err := range messages {
			if err != nil {
				return
			}
			// The browser logs every failed request a second time as a
			// message from the source "network"; the network events below
			// say the same with the status and the URL.
			if msg.Source == "network" {
				continue
			}
			p := Problem{Text: msg.Text}
			switch {
			case msg.IsException():
				p.Kind = "exception"
			case msg.Type == chromedp.ConsoleError:
				p.Kind, p.Level = "console", "error"
			case msg.Type == chromedp.ConsoleWarning:
				p.Kind, p.Level = "console", "warning"
			default:
				continue
			}
			if msg.URL != "" {
				p.Where = fmt.Sprintf("%s:%d:%d", shortURL(msg.URL), msg.Line+1, msg.Column+1)
			}
			l.add(p)
		}
	}()
	return chromedp.Listen(ctx, func(ev any) {
		switch e := ev.(type) {
		case *network.EventRequestWillBeSent:
			if e.Request != nil {
				l.rememberURL(e.RequestID, e.Request.URL)
			}
		case *network.EventLoadingFailed:
			// A request the page itself cancelled (navigating away, an
			// aborted fetch) is not a defect.
			if e.Canceled {
				return
			}
			text := e.ErrorText
			if e.BlockedReason != "" {
				text += " (blocked: " + string(e.BlockedReason) + ")"
			}
			if e.CorsErrorStatus != nil {
				text += " (CORS: " + string(e.CorsErrorStatus.CorsError) + ")"
			}
			l.add(Problem{Kind: "request_failed", Text: text, URL: l.urlOf(e.RequestID)})
		case *network.EventResponseReceived:
			// The browser asks for /favicon.ico on its own; a site without
			// one has no defect a person would notice.
			if e.Response != nil && e.Response.Status >= 400 && !strings.HasSuffix(strings.SplitN(e.Response.URL, "?", 2)[0], "/favicon.ico") {
				l.add(Problem{Kind: "http_error", Status: e.Response.Status,
					Text: strings.TrimSpace(e.Response.StatusText), URL: e.Response.URL})
			}
		}
	})
}

// shortURL keeps the last path segment of a script URL: "app.js" says where,
// the host and the hash in front of it only take room.
func shortURL(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if i := strings.LastIndex(u, "/"); i >= 0 && i < len(u)-1 {
		return u[i+1:]
	}
	return u
}
