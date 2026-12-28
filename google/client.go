// Package google works in the Google account of a person: Gmail, Calendar and
// Drive, with a token that person signed in for.
package google

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/benjaminLedel/covey-plugin-sdk/target"
)

// Client speaks the Google APIs as one person.
type Client struct {
	Address string // the person's own
	Token   string
	HTTP    *http.Client
	gmail   string
	api     string
}

// newClient reads the credential: google_url is the person's address, with
// api=<base> behind it in tests; google_token a delegated access token.
func newClient(cred target.Credential) (*Client, error) {
	c := &Client{Token: strings.TrimSpace(cred.Token), HTTP: target.Client("google", 60*time.Second),
		gmail: "https://gmail.googleapis.com", api: "https://www.googleapis.com"}
	for _, part := range strings.Fields(cred.BaseURL) {
		if base, ok := strings.CutPrefix(part, "api="); ok {
			u, err := url.Parse(base)
			if err != nil || u.Host == "" || (u.Scheme != "https" && u.Hostname() != "127.0.0.1") {
				return nil, fmt.Errorf("google_url: %q must be https", base)
			}
			c.gmail, c.api = strings.TrimRight(base, "/"), strings.TrimRight(base, "/")
			continue
		}
		a, err := mail.ParseAddress(part)
		if err != nil || a.Address != part || c.Address != "" {
			return nil, fmt.Errorf("google_url: expected one mail address")
		}
		c.Address = part
	}
	if c.Address == "" || c.Token == "" {
		return nil, fmt.Errorf("no Google account is connected")
	}
	return c, nil
}

// APIError is a request Google refused.
type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string { return fmt.Sprintf("google: HTTP %d (%s)", e.Status, e.Msg) }

func refused(resp *http.Response) error {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &e)
	if e.Error.Message == "" {
		e.Error.Message = strings.ToValidUTF8(fmt.Sprintf("%.200s", data), "")
	}
	return &APIError{Status: resp.StatusCode, Msg: e.Error.Message}
}

func (c *Client) send(ctx context.Context, method, u, ctype string, body io.Reader, more ...string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	for i := 0; i+1 < len(more); i += 2 {
		req.Header.Set(more[i], more[i+1])
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return nil, refused(resp)
	}
	return resp, nil
}

// do sends one request with JSON on both sides. The answer is limited to what
// a mail of the largest size Gmail takes needs.
func (c *Client) do(ctx context.Context, method, u string, in, out any) error {
	var body io.Reader
	ctype := ""
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, ctype = bytes.NewReader(data), "application/json"
	}
	resp, err := c.send(ctx, method, u, ctype, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 48<<20)).Decode(out)
}
