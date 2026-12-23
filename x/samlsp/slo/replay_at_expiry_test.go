package slo_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dsig "github.com/russellhaering/goxmldsig"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/x/samlsp"
	"github.com/crewjam/saml/x/samlsp/slo"
)

// expiringReplayState is a samlsp.ReplayState that does what the interface
// allows: it keeps each record until its expiry has passed by now, and no
// longer.
type expiringReplayState struct {
	now     func() time.Time
	records map[string]time.Time
}

func (s *expiringReplayState) Consume(_ context.Context, key []byte, expiresAt time.Time) error {
	now := s.now()
	if recorded, ok := s.records[string(key)]; ok && !now.After(recorded) {
		return saml.ErrAssertionReplayed
	}
	s.records[string(key)] = expiresAt
	return nil
}

// A LogoutResponse is checked against the time read while it is validated,
// and recorded after that. If its deadline passes in between, the record of
// its first use has expired, and the response must be refused all the same.
func TestParseResponseReplayAtExpiry(t *testing.T) {
	for _, binding := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		t.Run(binding, func(t *testing.T) {
			issued := time.Now().UTC().Truncate(time.Second)
			deadline := issued.Add(saml.MaxIssueDelay)
			clock := dsig.NewFakeClockAt(issued)
			setClock := func(at time.Time) { *clock = *dsig.NewFakeClockAt(at) }
			state := &expiringReplayState{now: clock.Now, records: map[string]time.Time{}}

			ti := newTestIDP(t)
			ti.idp.Clock = clock
			_, s := newService(t, ti, nil, samlsp.WithClock(clock), samlsp.WithReplayState(state))
			alice := saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: "alice@example.com"}
			msg, err := s.Request(t.Context(), alice, "bye", samlsp.WithBinding(binding), slo.WithSessionIndex("index-1"))
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			ti.idp.ServeSLO(w, browser(t, msg))
			if !ti.loggedOut {
				t.Fatalf("the IdP did not end the session: %d %s", w.Code, w.Body.String())
			}
			// parse delivers the IdP's LogoutResponse at arrives; the clock
			// reads recorded by the time it reaches the replay state.
			parse := func(arrives, recorded time.Time) error {
				setClock(arrives)
				state.now = func() time.Time {
					setClock(recorded)
					return recorded
				}
				back := postForm(spSLOURL, formValues(w.Body.String()))
				if loc := w.Header().Get("Location"); loc != "" {
					back = httptest.NewRequest(http.MethodGet, loc, nil)
				}
				_, err := s.ParseResponse(t.Context(), back, msg.ID)
				return err
			}

			if err := parse(issued, issued); err != nil {
				t.Fatalf("first delivery: %v (%v)", err, errors.Unwrap(err))
			}
			if err := parse(issued, issued); !errors.Is(err, saml.ErrAssertionReplayed) {
				t.Errorf("replayed at once: got %v (%v)", err, errors.Unwrap(err))
			}
			// The deadline is inclusive: the record is still held at it.
			if err := parse(deadline, deadline); !errors.Is(err, saml.ErrAssertionReplayed) {
				t.Errorf("replayed at the deadline: got %v (%v)", err, errors.Unwrap(err))
			}
			if err := parse(deadline, deadline.Add(time.Nanosecond)); !errors.Is(err, saml.ErrExpired) {
				t.Errorf("replayed across the deadline: got %v (%v), want saml.ErrExpired", err, errors.Unwrap(err))
			}
		})
	}
}
