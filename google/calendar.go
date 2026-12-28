package google

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	_ "time/tzdata" // the sandbox need not have the zones
)

// when is a point in time, or a whole day.
type when struct {
	DateTime string `json:"dateTime,omitempty"`
	Date     string `json:"date,omitempty"`
	TimeZone string `json:"timeZone,omitempty"`
}

func zone(name string) (*time.Location, error) {
	if strings.TrimSpace(name) == "" {
		return time.UTC, nil
	}
	loc, err := time.LoadLocation(strings.TrimSpace(name))
	if err != nil {
		return nil, fmt.Errorf("timezone %q is not known — write it as Europe/Berlin", name)
	}
	return loc, nil
}

// instant reads the times an agent writes: with an offset, without one in the
// time zone named beside it, or a bare day.
func instant(s string, loc *time.Location) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", time.DateOnly} {
		if t, err := time.ParseInLocation(layout, s, loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q is no time — write it as 2026-10-21T09:00:00", s)
}

func (in params) span() (from, until time.Time, err error) {
	loc, err := zone(in.TimeZone)
	if err != nil {
		return from, until, err
	}
	if from, err = instant(in.From, loc); err != nil {
		return from, until, fmt.Errorf("from: %w", err)
	}
	if until, err = instant(in.Until, loc); err != nil {
		return from, until, fmt.Errorf("until: %w", err)
	}
	return from, until, nil
}

type attendee struct {
	Email    string `json:"email"`
	Name     string `json:"displayName,omitempty"`
	Response string `json:"responseStatus,omitempty"`
	Comment  string `json:"comment,omitempty"`
	Optional bool   `json:"optional,omitempty"`
	Resource bool   `json:"resource,omitempty"`
	Self     bool   `json:"self,omitempty"`
}

type event struct {
	ID        string     `json:"id"`
	Summary   string     `json:"summary"`
	Status    string     `json:"status,omitempty"`
	Start     when       `json:"start"`
	End       when       `json:"end"`
	Location  string     `json:"location,omitempty"`
	Text      string     `json:"description,omitempty"`
	Organizer *attendee  `json:"organizer,omitempty"`
	Attendees []attendee `json:"attendees,omitempty"`
	Meet      string     `json:"hangoutLink,omitempty"`
	Link      string     `json:"htmlLink,omitempty"`
}

func (c *Client) eventURL(id string, q url.Values) string {
	u := c.api + "/calendar/v3/calendars/primary/events"
	if id != "" {
		u += "/" + url.PathEscape(id)
	}
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

func (c *Client) listEvents(ctx context.Context, in params) (any, error) {
	from, until, err := in.span()
	if err != nil {
		return nil, err
	}
	q := url.Values{"timeMin": {from.Format(time.RFC3339)}, "timeMax": {until.Format(time.RFC3339)}, "singleEvents": {"true"}, "orderBy": {"startTime"}, "maxResults": {"100"}}
	if in.TimeZone != "" {
		q.Set("timeZone", in.TimeZone)
	}
	var out struct {
		Items []event `json:"items"`
		Next  string  `json:"nextPageToken"`
	}
	if err := c.do(ctx, http.MethodGet, c.eventURL("", q), nil, &out); err != nil {
		return nil, err
	}
	for i := range out.Items {
		if r := []rune(out.Items[i].Text); len(r) > 500 {
			out.Items[i].Text = string(r[:500]) + "…"
		}
	}
	res := map[string]any{"events": out.Items}
	if out.Next != "" {
		res["truncated"] = true
	}
	return res, nil
}

func (c *Client) createEvent(ctx context.Context, in params) (any, error) {
	if in.Subject == "" || in.Start == "" || in.End == "" {
		return nil, fmt.Errorf("subject, start and end needed")
	}
	loc, err := zone(in.TimeZone)
	if err != nil {
		return nil, err
	}
	at := func(s string) (when, error) {
		if _, err := time.Parse(time.DateOnly, strings.TrimSpace(s)); err == nil {
			return when{Date: strings.TrimSpace(s)}, nil
		}
		t, err := instant(s, loc)
		return when{DateTime: t.Format(time.RFC3339), TimeZone: orDefault(in.TimeZone, "UTC")}, err
	}
	ev := map[string]any{"summary": in.Subject, "description": in.Body, "location": in.Location}
	if ev["start"], err = at(in.Start); err != nil {
		return nil, err
	}
	if ev["end"], err = at(in.End); err != nil {
		return nil, err
	}
	who, err := addresses(in.Attendees)
	if err != nil {
		return nil, err
	}
	var as []attendee
	for _, a := range who {
		as = append(as, attendee{Email: a.Address})
	}
	ev["attendees"] = as
	q := url.Values{"sendUpdates": {"all"}}
	if in.Online {
		id := make([]byte, 12)
		_, _ = rand.Read(id)
		ev["conferenceData"] = map[string]any{"createRequest": map[string]any{"requestId": hex.EncodeToString(id),
			"conferenceSolutionKey": map[string]string{"type": "hangoutsMeet"}}}
		q.Set("conferenceDataVersion", "1")
	}
	var out event
	if err := c.do(ctx, http.MethodPost, c.eventURL("", q), ev, &out); err != nil {
		return nil, err
	}
	return map[string]any{"id": out.ID, "web_link": out.Link, "meeting": out.Meet, "invited": len(as)}, nil
}

func (c *Client) respond(ctx context.Context, in params) (any, error) {
	if in.ID == "" {
		return nil, fmt.Errorf("id missing")
	}
	response := map[string]string{"accept": "accepted", "decline": "declined", "tentative": "tentative"}[in.Response]
	if response == "" {
		return nil, fmt.Errorf("response must be accept, decline or tentative, not %q", in.Response)
	}
	var ev event
	if err := c.do(ctx, http.MethodGet, c.eventURL(in.ID, nil), nil, &ev); err != nil {
		return nil, err
	}
	mine := false
	for i, a := range ev.Attendees {
		if a.Self || strings.EqualFold(a.Email, c.Address) {
			mine = true
			ev.Attendees[i].Response, ev.Attendees[i].Comment = response, in.Comment
		}
	}
	if !mine {
		return nil, fmt.Errorf("the person is not invited to this event")
	}
	// The list replaces the one that is there, so all of it goes back.
	return map[string]any{"id": in.ID, "response": in.Response},
		c.do(ctx, http.MethodPatch, c.eventURL(in.ID, url.Values{"sendUpdates": {"all"}}), map[string]any{"attendees": ev.Attendees}, nil)
}

func (c *Client) cancelEvent(ctx context.Context, in params) (any, error) {
	if in.ID == "" {
		return nil, fmt.Errorf("id missing")
	}
	return map[string]any{"id": in.ID, "cancelled": true}, c.do(ctx, http.MethodDelete, c.eventURL(in.ID, url.Values{"sendUpdates": {"all"}}), nil, nil)
}

func (c *Client) freeBusy(ctx context.Context, in params) (any, error) {
	from, until, err := in.span()
	if err != nil {
		return nil, err
	}
	if len(in.Emails) == 0 {
		in.Emails = []string{"primary"}
	}
	items := []map[string]string{}
	for _, e := range in.Emails {
		items = append(items, map[string]string{"id": strings.TrimSpace(e)})
	}
	var out struct {
		Calendars map[string]struct {
			Busy []struct {
				Start string `json:"start"`
				End   string `json:"end"`
			} `json:"busy"`
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors,omitempty"`
		} `json:"calendars"`
	}
	err = c.do(ctx, http.MethodPost, c.api+"/calendar/v3/freeBusy", map[string]any{"timeMin": from.Format(time.RFC3339),
		"timeMax": until.Format(time.RFC3339), "timeZone": orDefault(in.TimeZone, "UTC"), "items": items}, &out)
	return out.Calendars, err
}
